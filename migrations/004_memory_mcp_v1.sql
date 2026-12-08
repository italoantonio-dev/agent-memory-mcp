-- Additive V1 delta. Preconditions: migrations 001 and 003 reviewed/applied.
-- Does not publish proposals as ACL grants and does not delete expired content.
CREATE TABLE memory.memory_share_proposals (
  proposal_id uuid PRIMARY KEY,
  item_id uuid NOT NULL,
  owner_principal_id text NOT NULL,
  proposer_principal_id text NOT NULL,
  recipient_principal_id text NOT NULL,
  purpose text NOT NULL CHECK (length(trim(purpose)) > 0),
  collaboration_ref text NOT NULL CHECK (length(trim(collaboration_ref)) > 0),
  proposed_until timestamptz NOT NULL,
  state text NOT NULL DEFAULT 'pending' CHECK (state = 'pending'),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (owner_principal_id = proposer_principal_id),
  CHECK (recipient_principal_id <> owner_principal_id),
  CHECK (proposed_until > created_at),
  FOREIGN KEY (item_id, owner_principal_id)
    REFERENCES memory.memory_items(item_id, owner_principal_id)
);
ALTER TABLE memory.memory_share_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_share_proposals FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_share_proposal_read_parties
  ON memory.memory_share_proposals FOR SELECT
  USING (proposer_principal_id = memory.current_principal_id()
         OR recipient_principal_id = memory.current_principal_id());
CREATE POLICY memory_share_proposal_insert_owner
  ON memory.memory_share_proposals FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND proposer_principal_id = memory.current_principal_id());

-- Hide expired items and all their children from ordinary runtime reads.
DROP POLICY memory_items_read_owner_or_grant ON memory.memory_items;
CREATE POLICY memory_items_read_owner_or_grant ON memory.memory_items FOR SELECT
  USING (
    (expires_at IS NULL OR expires_at > now())
    AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL')
    AND NOT EXISTS (SELECT 1 FROM memory.memory_acl deny_acl
      WHERE deny_acl.item_id = memory_items.item_id
        AND deny_acl.owner_principal_id = memory_items.owner_principal_id
        AND deny_acl.subject_principal_id = memory.current_principal_id()
        AND deny_acl.action = 'read' AND deny_acl.effect = 'deny'
        AND deny_acl.revoked_at IS NULL
        AND now() >= deny_acl.valid_from AND now() < deny_acl.valid_until)
    AND (owner_principal_id = memory.current_principal_id() OR EXISTS (
      SELECT 1 FROM memory.memory_acl allow_acl
      WHERE allow_acl.item_id = memory_items.item_id
        AND allow_acl.owner_principal_id = memory_items.owner_principal_id
        AND allow_acl.subject_principal_id = memory.current_principal_id()
        AND allow_acl.action = 'read' AND allow_acl.effect = 'allow'
        AND allow_acl.revoked_at IS NULL
        AND length(trim(allow_acl.purpose)) > 0
        AND length(trim(allow_acl.collaboration_ref)) > 0
        AND now() >= allow_acl.valid_from AND now() < allow_acl.valid_until))
  );
DROP POLICY memory_items_write_owner ON memory.memory_items;
CREATE POLICY memory_items_write_owner ON memory.memory_items FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id()
              AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL')
              AND (expires_at IS NULL OR expires_at > now()));
DROP POLICY memory_items_update_owner ON memory.memory_items;
CREATE POLICY memory_items_update_owner ON memory.memory_items FOR UPDATE
  USING (owner_principal_id = memory.current_principal_id())
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL')
              AND (expires_at IS NULL OR expires_at > now()));
-- The item policy still applies through EXISTS subqueries on child policies.
DROP POLICY memory_versions_read_authorized_item ON memory.memory_item_versions;
CREATE POLICY memory_versions_read_authorized_item ON memory.memory_item_versions FOR SELECT
  USING (EXISTS (SELECT 1 FROM memory.memory_items item
                 WHERE item.item_id = memory_item_versions.item_id));
DROP POLICY memory_sources_read_owner ON memory.memory_sources;
-- The owner must see the source before its first link exists; otherwise the
-- source_links INSERT policy cannot see its own parent source.
CREATE POLICY memory_sources_read_owner ON memory.memory_sources FOR SELECT
  USING (owner_principal_id = memory.current_principal_id()
         AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL'));
DROP POLICY memory_sources_read_shared_item ON memory.memory_sources;
CREATE POLICY memory_sources_read_shared_item ON memory.memory_sources FOR SELECT
  USING (classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL') AND EXISTS (
    SELECT 1 FROM memory.memory_source_links link
    JOIN memory.memory_items item ON item.item_id=link.item_id
    WHERE link.source_id=memory_sources.source_id));

-- The source INSERT check in 003 would make the source_links INSERT policy
-- evaluate the source SELECT policy, which in turn reads source_links: an
-- unbreakable RLS cycle before the first link exists. The composite FK on
-- (source_id, owner_principal_id) already guarantees the source belongs to the
-- same owner as the link.
DROP POLICY memory_source_links_insert_owner ON memory.memory_source_links;
CREATE POLICY memory_source_links_insert_owner ON memory.memory_source_links FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND EXISTS (SELECT 1 FROM memory.memory_items item
                          WHERE item.item_id = memory_source_links.item_id
                            AND item.owner_principal_id = memory_source_links.owner_principal_id));

-- Proposals are immutable pending records. Resolution workflow is a later gate.
CREATE TRIGGER memory_share_proposals_immutable
  BEFORE UPDATE OR DELETE ON memory.memory_share_proposals
  FOR EACH ROW EXECUTE FUNCTION memory.reject_history_mutation();

CREATE INDEX memory_share_proposal_parties_idx
  ON memory.memory_share_proposals (recipient_principal_id, created_at DESC);

-- Defense in depth: direct runtime inserts cannot link a more-classified source
-- while leaving the parent item at a lower class. Classification only increases.
CREATE OR REPLACE FUNCTION memory.guard_memory_item_update()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE old_rank integer; new_rank integer;
BEGIN
  IF NEW.owner_principal_id <> OLD.owner_principal_id
     OR NEW.space_id <> OLD.space_id OR NEW.item_type <> OLD.item_type THEN
    RAISE EXCEPTION 'memory item owner, space, and type are immutable';
  END IF;
  IF NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
    RAISE EXCEPTION 'memory item expiry is immutable after creation';
  END IF;
  old_rank := CASE OLD.classification WHEN 'PUBLIC' THEN 0 WHEN 'INTERNAL' THEN 1
    WHEN 'CONFIDENTIAL' THEN 2 WHEN 'RESTRICTED' THEN 3 WHEN 'SECRET_REFERENCE' THEN 4 END;
  new_rank := CASE NEW.classification WHEN 'PUBLIC' THEN 0 WHEN 'INTERNAL' THEN 1
    WHEN 'CONFIDENTIAL' THEN 2 WHEN 'RESTRICTED' THEN 3 WHEN 'SECRET_REFERENCE' THEN 4 END;
  IF new_rank < old_rank THEN RAISE EXCEPTION 'classification cannot be lowered'; END IF;
  IF NEW.current_version_no < OLD.current_version_no THEN
    RAISE EXCEPTION 'current version cannot move backwards';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION memory.raise_item_classification_from_source()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  UPDATE memory.memory_items item
     SET classification = CASE src.classification
       WHEN 'PUBLIC' THEN item.classification
       WHEN 'INTERNAL' THEN CASE WHEN item.classification='PUBLIC' THEN 'INTERNAL' ELSE item.classification END
       WHEN 'CONFIDENTIAL' THEN CASE WHEN item.classification IN ('PUBLIC','INTERNAL') THEN 'CONFIDENTIAL' ELSE item.classification END
       WHEN 'RESTRICTED' THEN CASE WHEN item.classification IN ('PUBLIC','INTERNAL','CONFIDENTIAL') THEN 'RESTRICTED' ELSE item.classification END
       WHEN 'SECRET_REFERENCE' THEN 'SECRET_REFERENCE'
       ELSE item.classification END
    FROM memory.memory_sources src
   WHERE src.source_id = NEW.source_id
     AND item.item_id = NEW.item_id
     AND item.owner_principal_id = NEW.owner_principal_id;
  RETURN NEW;
END;
$$;
CREATE TRIGGER memory_source_link_raise_classification
  AFTER INSERT ON memory.memory_source_links
  FOR EACH ROW EXECUTE FUNCTION memory.raise_item_classification_from_source();
