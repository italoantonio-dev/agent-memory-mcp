-- DRAFT ONLY: ITV-DAD-ARQ-001 v0.1, ITV-DAD-MOD-001 v0.1 and ITV-DAD-SEG-001 v1.4
-- are proposals. Do not apply until physical design, roles, identity, RLS,
-- retention, backup and environment gates are formally approved.
-- No extension installation, grants, or production target are included here.
CREATE SCHEMA IF NOT EXISTS memory;

CREATE OR REPLACE FUNCTION memory.current_principal_id()
RETURNS text LANGUAGE sql STABLE PARALLEL SAFE AS $$
  SELECT NULLIF(current_setting('app.principal_id', true), '')
$$;

CREATE TABLE memory.memory_spaces (
  space_id uuid PRIMARY KEY,
  owner_principal_id text NOT NULL,
  space_type text NOT NULL CHECK (space_type IN ('agent_specialized', 'learning')),
  classification text NOT NULL CHECK (classification IN
    ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET_REFERENCE')),
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'archived')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (space_id, owner_principal_id),
  UNIQUE (owner_principal_id, space_type)
);

CREATE TABLE memory.memory_items (
  item_id uuid PRIMARY KEY,
  space_id uuid NOT NULL,
  owner_principal_id text NOT NULL,
  item_type text NOT NULL CHECK (item_type IN ('experience', 'knowledge', 'learning')),
  classification text NOT NULL CHECK (classification IN
    ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET_REFERENCE')),
  validation_state text NOT NULL DEFAULT 'draft' CHECK (validation_state IN
    ('draft', 'provisional', 'in_review', 'validated', 'institutional', 'superseded', 'rejected', 'archived')),
  current_version_no integer NOT NULL DEFAULT 1 CHECK (current_version_no > 0),
  created_by_principal_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  UNIQUE (item_id, owner_principal_id),
  FOREIGN KEY (space_id, owner_principal_id)
    REFERENCES memory.memory_spaces(space_id, owner_principal_id)
);

CREATE TABLE memory.memory_item_versions (
  version_id uuid PRIMARY KEY,
  item_id uuid NOT NULL,
  owner_principal_id text NOT NULL,
  version_no integer NOT NULL CHECK (version_no > 0),
  title text,
  content jsonb NOT NULL,
  content_sha256 char(64) NOT NULL,
  change_reason text NOT NULL,
  created_by_principal_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (item_id, version_no),
  UNIQUE (version_id, item_id, owner_principal_id),
  FOREIGN KEY (item_id, owner_principal_id)
    REFERENCES memory.memory_items(item_id, owner_principal_id)
);

CREATE TABLE memory.memory_experiences (
  experience_id uuid PRIMARY KEY,
  item_id uuid NOT NULL,
  version_id uuid NOT NULL,
  owner_principal_id text NOT NULL,
  experience_type text NOT NULL,
  occurred_at timestamptz NOT NULL,
  task_ref text,
  outcome jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by_principal_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (version_id, item_id, owner_principal_id)
    REFERENCES memory.memory_item_versions(version_id, item_id, owner_principal_id),
  FOREIGN KEY (item_id, owner_principal_id)
    REFERENCES memory.memory_items(item_id, owner_principal_id)
);

CREATE TABLE memory.memory_sources (
  source_id uuid PRIMARY KEY,
  owner_principal_id text NOT NULL,
  source_type text NOT NULL CHECK (source_type IN ('document', 'url', 'conversation', 'task', 'other')),
  source_uri text,
  source_title text,
  license_or_terms text,
  source_sha256 char(64),
  classification text NOT NULL CHECK (classification IN
    ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET_REFERENCE')),
  created_by_principal_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (source_id, owner_principal_id)
);

CREATE TABLE memory.memory_source_links (
  source_link_id uuid PRIMARY KEY,
  version_id uuid NOT NULL,
  item_id uuid NOT NULL,
  owner_principal_id text NOT NULL,
  source_id uuid NOT NULL,
  relationship text NOT NULL DEFAULT 'supports',
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (version_id, item_id, owner_principal_id)
    REFERENCES memory.memory_item_versions(version_id, item_id, owner_principal_id),
  FOREIGN KEY (item_id, owner_principal_id)
    REFERENCES memory.memory_items(item_id, owner_principal_id),
  FOREIGN KEY (source_id, owner_principal_id)
    REFERENCES memory.memory_sources(source_id, owner_principal_id)
);

CREATE TABLE memory.memory_acl (
  acl_id uuid PRIMARY KEY,
  item_id uuid NOT NULL,
  owner_principal_id text NOT NULL,
  subject_principal_id text NOT NULL,
  action text NOT NULL CHECK (action IN ('read', 'review')),
  effect text NOT NULL CHECK (effect IN ('allow', 'deny')),
  purpose text NOT NULL CHECK (length(trim(purpose)) > 0),
  collaboration_ref text NOT NULL,
  valid_from timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  revoked_at timestamptz,
  grantor_principal_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (valid_until > valid_from),
  CHECK (subject_principal_id <> owner_principal_id),
  CHECK (grantor_principal_id = owner_principal_id),
  FOREIGN KEY (item_id, owner_principal_id)
    REFERENCES memory.memory_items(item_id, owner_principal_id)
);

CREATE TABLE memory.audit_events (
  audit_event_id uuid PRIMARY KEY,
  actor_principal_id text,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id text,
  outcome text NOT NULL CHECK (outcome IN ('allowed', 'denied', 'recorded', 'failed')),
  reason_code text NOT NULL,
  correlation_id text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  occurred_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX memory_items_owner_state_idx
  ON memory.memory_items (owner_principal_id, validation_state, updated_at DESC);
CREATE INDEX memory_versions_item_no_idx
  ON memory.memory_item_versions (item_id, version_no DESC);
CREATE INDEX memory_experiences_owner_time_idx
  ON memory.memory_experiences (owner_principal_id, occurred_at DESC);
CREATE INDEX memory_source_links_version_idx
  ON memory.memory_source_links (version_id);
CREATE INDEX memory_acl_subject_active_idx
  ON memory.memory_acl (subject_principal_id, item_id, action, valid_until)
  WHERE revoked_at IS NULL AND effect = 'allow';
CREATE INDEX memory_audit_actor_time_idx
  ON memory.audit_events (actor_principal_id, occurred_at DESC);

-- Append-only history protections. Runtime must not own these tables or bypass RLS.
CREATE OR REPLACE FUNCTION memory.reject_history_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'immutable history table: %', TG_TABLE_NAME;
END;
$$;
CREATE TRIGGER memory_item_versions_immutable
  BEFORE UPDATE OR DELETE ON memory.memory_item_versions
  FOR EACH ROW EXECUTE FUNCTION memory.reject_history_mutation();
CREATE TRIGGER audit_events_immutable
  BEFORE UPDATE OR DELETE ON memory.audit_events
  FOR EACH ROW EXECUTE FUNCTION memory.reject_history_mutation();
CREATE TRIGGER memory_sources_immutable
  BEFORE UPDATE OR DELETE ON memory.memory_sources
  FOR EACH ROW EXECUTE FUNCTION memory.reject_history_mutation();
CREATE TRIGGER memory_source_links_immutable
  BEFORE UPDATE OR DELETE ON memory.memory_source_links
  FOR EACH ROW EXECUTE FUNCTION memory.reject_history_mutation();

CREATE OR REPLACE FUNCTION memory.guard_memory_item_update()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE old_rank integer; new_rank integer;
BEGIN
  IF NEW.owner_principal_id <> OLD.owner_principal_id
     OR NEW.space_id <> OLD.space_id OR NEW.item_type <> OLD.item_type THEN
    RAISE EXCEPTION 'memory item owner, space, and type are immutable';
  END IF;
  old_rank := CASE OLD.classification WHEN 'PUBLIC' THEN 0 WHEN 'INTERNAL' THEN 1
    WHEN 'CONFIDENTIAL' THEN 2 WHEN 'RESTRICTED' THEN 3 WHEN 'SECRET_REFERENCE' THEN 4 END;
  new_rank := CASE NEW.classification WHEN 'PUBLIC' THEN 0 WHEN 'INTERNAL' THEN 1
    WHEN 'CONFIDENTIAL' THEN 2 WHEN 'RESTRICTED' THEN 3 WHEN 'SECRET_REFERENCE' THEN 4 END;
  IF new_rank < old_rank THEN
    RAISE EXCEPTION 'classification cannot be lowered';
  END IF;
  IF NEW.current_version_no < OLD.current_version_no THEN
    RAISE EXCEPTION 'current version cannot move backwards';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER memory_items_update_guard
  BEFORE UPDATE ON memory.memory_items
  FOR EACH ROW EXECUTE FUNCTION memory.guard_memory_item_update();

CREATE OR REPLACE FUNCTION memory.guard_acl_revocation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
     OR (NEW.acl_id, NEW.item_id, NEW.owner_principal_id, NEW.subject_principal_id,
         NEW.action, NEW.effect, NEW.purpose, NEW.collaboration_ref, NEW.valid_from,
         NEW.valid_until, NEW.grantor_principal_id, NEW.created_at)
        IS DISTINCT FROM
        (OLD.acl_id, OLD.item_id, OLD.owner_principal_id, OLD.subject_principal_id,
         OLD.action, OLD.effect, OLD.purpose, OLD.collaboration_ref, OLD.valid_from,
         OLD.valid_until, OLD.grantor_principal_id, OLD.created_at) THEN
    RAISE EXCEPTION 'ACL rows are immutable except one-way revocation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER memory_acl_revocation_guard
  BEFORE UPDATE ON memory.memory_acl
  FOR EACH ROW EXECUTE FUNCTION memory.guard_acl_revocation();

-- RLS is defense in depth, not identity verification. Only the trusted Memory
-- Service may set app.principal_id after validating an IdP token. Agents must
-- never receive a database connection. The runtime role must not own tables,
-- be superuser, or have BYPASSRLS. Verify with real roles and pooled connections.
ALTER TABLE memory.memory_spaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_spaces FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_spaces_read_owner ON memory.memory_spaces FOR SELECT
  USING (owner_principal_id = memory.current_principal_id());
CREATE POLICY memory_spaces_insert_owner ON memory.memory_spaces FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id());
CREATE POLICY memory_spaces_read_shared_item ON memory.memory_spaces FOR SELECT
  USING (owner_principal_id = memory.current_principal_id() OR EXISTS (
    SELECT 1 FROM memory.memory_items item WHERE item.space_id = memory_spaces.space_id
  ));

ALTER TABLE memory.memory_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_items FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_items_read_owner_or_grant ON memory.memory_items FOR SELECT
  USING (owner_principal_id = memory.current_principal_id() OR EXISTS (
    SELECT 1 FROM memory.memory_acl acl
    WHERE acl.item_id = memory_items.item_id
      AND acl.owner_principal_id = memory_items.owner_principal_id
      AND acl.subject_principal_id = memory.current_principal_id()
      AND acl.action = 'read' AND acl.effect = 'allow'
      AND acl.revoked_at IS NULL AND now() >= acl.valid_from AND now() < acl.valid_until
  ));
CREATE POLICY memory_items_write_owner ON memory.memory_items FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id());
CREATE POLICY memory_items_update_owner ON memory.memory_items FOR UPDATE
  USING (owner_principal_id = memory.current_principal_id())
  WITH CHECK (owner_principal_id = memory.current_principal_id());

ALTER TABLE memory.memory_item_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_item_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_versions_read_authorized_item ON memory.memory_item_versions FOR SELECT
  USING (EXISTS (SELECT 1 FROM memory.memory_items item
    WHERE item.item_id = memory_item_versions.item_id));
CREATE POLICY memory_versions_insert_owner ON memory.memory_item_versions FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id());

ALTER TABLE memory.memory_experiences ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_experiences FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_experiences_read_authorized_item ON memory.memory_experiences FOR SELECT
  USING (EXISTS (SELECT 1 FROM memory.memory_items item
    WHERE item.item_id = memory_experiences.item_id));
CREATE POLICY memory_experiences_insert_owner ON memory.memory_experiences FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id());

ALTER TABLE memory.memory_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_sources_read_owner ON memory.memory_sources FOR SELECT
  USING (owner_principal_id = memory.current_principal_id());
CREATE POLICY memory_sources_insert_owner ON memory.memory_sources FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id());
CREATE POLICY memory_sources_read_shared_item ON memory.memory_sources FOR SELECT
  USING (owner_principal_id = memory.current_principal_id() OR EXISTS (
    SELECT 1 FROM memory.memory_source_links link
    JOIN memory.memory_items item ON item.item_id = link.item_id
    WHERE link.source_id = memory_sources.source_id
  ));

ALTER TABLE memory.memory_source_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_source_links FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_source_links_read_authorized_item ON memory.memory_source_links FOR SELECT
  USING (EXISTS (SELECT 1 FROM memory.memory_items item
    WHERE item.item_id = memory_source_links.item_id));
CREATE POLICY memory_source_links_insert_owner ON memory.memory_source_links FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id());

ALTER TABLE memory.memory_acl ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_acl FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_acl_read_subject_or_owner ON memory.memory_acl FOR SELECT
  USING (subject_principal_id = memory.current_principal_id()
         OR owner_principal_id = memory.current_principal_id());
CREATE POLICY memory_acl_insert_owner ON memory.memory_acl FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND grantor_principal_id = memory.current_principal_id());
CREATE POLICY memory_acl_revoke_owner ON memory.memory_acl FOR UPDATE
  USING (owner_principal_id = memory.current_principal_id())
  WITH CHECK (owner_principal_id = memory.current_principal_id());

ALTER TABLE memory.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_audit_insert_actor ON memory.audit_events FOR INSERT
  WITH CHECK (actor_principal_id IS NULL
              OR actor_principal_id = memory.current_principal_id());
CREATE POLICY memory_audit_read_actor ON memory.audit_events FOR SELECT
  USING (actor_principal_id = memory.current_principal_id());
