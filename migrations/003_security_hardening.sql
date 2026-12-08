-- Draft additive hardening for the policy gaps found after 001.
-- Apply only after review/approval by running the integration script first.
-- This file intentionally has no BEGIN/COMMIT: the caller controls the transaction.

-- Restricted and secret-reference rows remain invisible even to their owner until
-- an approved policy exists. Shared rows require a live, item-specific read grant;
-- any active explicit deny for the principal takes precedence over every allow.
DROP POLICY memory_spaces_read_owner ON memory.memory_spaces;
CREATE POLICY memory_spaces_read_owner ON memory.memory_spaces FOR SELECT
  USING (owner_principal_id = memory.current_principal_id()
         AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL'));

DROP POLICY memory_spaces_insert_owner ON memory.memory_spaces;
CREATE POLICY memory_spaces_insert_owner ON memory.memory_spaces FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL'));

DROP POLICY memory_spaces_read_shared_item ON memory.memory_spaces;
CREATE POLICY memory_spaces_read_shared_item ON memory.memory_spaces FOR SELECT
  USING (classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL') AND EXISTS (
    SELECT 1 FROM memory.memory_items item
    WHERE item.space_id = memory_spaces.space_id
  ));

DROP POLICY memory_items_read_owner_or_grant ON memory.memory_items;
CREATE POLICY memory_items_read_owner_or_grant ON memory.memory_items FOR SELECT
  USING (
    classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL')
    AND NOT EXISTS (
      SELECT 1 FROM memory.memory_acl deny_acl
      WHERE deny_acl.item_id = memory_items.item_id
        AND deny_acl.owner_principal_id = memory_items.owner_principal_id
        AND deny_acl.subject_principal_id = memory.current_principal_id()
        AND deny_acl.action = 'read'
        AND deny_acl.effect = 'deny'
        AND deny_acl.revoked_at IS NULL
        AND now() >= deny_acl.valid_from AND now() < deny_acl.valid_until
    )
    AND (
      owner_principal_id = memory.current_principal_id()
      OR EXISTS (
        SELECT 1 FROM memory.memory_acl allow_acl
        WHERE allow_acl.item_id = memory_items.item_id
          AND allow_acl.owner_principal_id = memory_items.owner_principal_id
          AND allow_acl.subject_principal_id = memory.current_principal_id()
          AND allow_acl.action = 'read'
          AND allow_acl.effect = 'allow'
          AND allow_acl.revoked_at IS NULL
          AND length(trim(allow_acl.purpose)) > 0
          AND length(trim(allow_acl.collaboration_ref)) > 0
          AND now() >= allow_acl.valid_from AND now() < allow_acl.valid_until
      )
    )
  );

DROP POLICY memory_items_write_owner ON memory.memory_items;
CREATE POLICY memory_items_write_owner ON memory.memory_items FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id()
              AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL'));

DROP POLICY memory_items_update_owner ON memory.memory_items;
CREATE POLICY memory_items_update_owner ON memory.memory_items FOR UPDATE
  USING (owner_principal_id = memory.current_principal_id())
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL'));

-- Denying SELECT on a restricted item is not enough: prevent direct creation of
-- child records or grants whose parent item is outside the visible classification.
DROP POLICY memory_versions_insert_owner ON memory.memory_item_versions;
CREATE POLICY memory_versions_insert_owner ON memory.memory_item_versions FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id()
              AND EXISTS (SELECT 1 FROM memory.memory_items item
                          WHERE item.item_id = memory_item_versions.item_id
                            AND item.owner_principal_id = memory_item_versions.owner_principal_id));

DROP POLICY memory_experiences_insert_owner ON memory.memory_experiences;
CREATE POLICY memory_experiences_insert_owner ON memory.memory_experiences FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id()
              AND EXISTS (SELECT 1 FROM memory.memory_items item
                          WHERE item.item_id = memory_experiences.item_id
                            AND item.owner_principal_id = memory_experiences.owner_principal_id));

DROP POLICY memory_source_links_insert_owner ON memory.memory_source_links;
CREATE POLICY memory_source_links_insert_owner ON memory.memory_source_links FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND EXISTS (SELECT 1 FROM memory.memory_items item
                          WHERE item.item_id = memory_source_links.item_id
                            AND item.owner_principal_id = memory_source_links.owner_principal_id)
              AND EXISTS (SELECT 1 FROM memory.memory_sources source
                          WHERE source.source_id = memory_source_links.source_id
                            AND source.owner_principal_id = memory_source_links.owner_principal_id));

DROP POLICY memory_acl_insert_owner ON memory.memory_acl;
CREATE POLICY memory_acl_insert_owner ON memory.memory_acl FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND grantor_principal_id = memory.current_principal_id()
              AND EXISTS (SELECT 1 FROM memory.memory_items item
                          WHERE item.item_id = memory_acl.item_id
                            AND item.owner_principal_id = memory_acl.owner_principal_id));

-- Source metadata inherits the same visibility boundary as its linked item.
DROP POLICY memory_sources_read_owner ON memory.memory_sources;
CREATE POLICY memory_sources_read_owner ON memory.memory_sources FOR SELECT
  USING (owner_principal_id = memory.current_principal_id()
         AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL'));

DROP POLICY memory_sources_insert_owner ON memory.memory_sources;
CREATE POLICY memory_sources_insert_owner ON memory.memory_sources FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id()
              AND created_by_principal_id = memory.current_principal_id()
              AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL'));

DROP POLICY memory_sources_read_shared_item ON memory.memory_sources;
CREATE POLICY memory_sources_read_shared_item ON memory.memory_sources FOR SELECT
  USING (classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL') AND EXISTS (
    SELECT 1 FROM memory.memory_source_links link
    JOIN memory.memory_items item ON item.item_id = link.item_id
    WHERE link.source_id = memory_sources.source_id
  ));
