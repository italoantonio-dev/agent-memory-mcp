-- Additive Memory MCP V1.1 delta. Apply only after reviewed V1 migrations 001,
-- 003, 004 and 005, against an isolated DEV database with a verified backup.
-- Learner assertions and reviewer decisions are stored separately. No DDL runs
-- automatically from the application.
BEGIN;

CREATE TABLE memory.memory_idempotency_keys (
  owner_principal_id text NOT NULL,
  idempotency_key_sha256 char(64) NOT NULL
    CHECK (idempotency_key_sha256 ~ '^[0-9a-f]{64}$'),
  request_sha256 char(64) NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
  item_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (owner_principal_id, idempotency_key_sha256),
  FOREIGN KEY (item_id, owner_principal_id)
    REFERENCES memory.memory_items(item_id, owner_principal_id)
    DEFERRABLE INITIALLY DEFERRED
);
ALTER TABLE memory.memory_idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_idempotency_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_learning_idempotency_owner_read
  ON memory.memory_idempotency_keys FOR SELECT
  USING (owner_principal_id = memory.current_principal_id());
CREATE POLICY memory_learning_idempotency_owner_insert
  ON memory.memory_idempotency_keys FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id());
CREATE TRIGGER memory_learning_idempotency_immutable
  BEFORE UPDATE OR DELETE ON memory.memory_idempotency_keys
  FOR EACH ROW EXECUTE FUNCTION memory.reject_history_mutation();

CREATE TABLE memory.memory_learning_reviews (
  review_id uuid PRIMARY KEY,
  item_id uuid NOT NULL,
  owner_principal_id text NOT NULL,
  reviewer_principal_id text NOT NULL,
  reviewed_version_no integer NOT NULL CHECK (reviewed_version_no > 0),
  decision text NOT NULL CHECK (decision IN ('approved', 'needs_revision', 'rejected')),
  assessed_competencies jsonb NOT NULL CHECK (jsonb_typeof(assessed_competencies) = 'array'),
  evidence_ids jsonb NOT NULL CHECK (jsonb_typeof(evidence_ids) = 'array'),
  feedback text NOT NULL CHECK (length(trim(feedback)) > 0),
  rationale text NOT NULL CHECK (length(trim(rationale)) > 0),
  reviewed_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (item_id, owner_principal_id)
    REFERENCES memory.memory_items(item_id, owner_principal_id),
  CHECK (owner_principal_id <> reviewer_principal_id)
);
ALTER TABLE memory.memory_learning_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_learning_reviews FORCE ROW LEVEL SECURITY;

-- Granting review access is explicit, item-scoped and time-bounded. Explicit
-- deny overrides allow. The service additionally requires verified token scope
-- `learning:review`; the scope itself never comes from tool arguments.
CREATE POLICY memory_items_read_learning_reviewer
  ON memory.memory_items FOR SELECT
  USING (
    item_type = 'learning'
    AND (expires_at IS NULL OR expires_at > now())
    AND classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL')
    AND EXISTS (
      SELECT 1 FROM memory.memory_acl allow_review
       WHERE allow_review.item_id = memory_items.item_id
         AND allow_review.owner_principal_id = memory_items.owner_principal_id
         AND allow_review.subject_principal_id = memory.current_principal_id()
         AND allow_review.action = 'review' AND allow_review.effect = 'allow'
         AND allow_review.revoked_at IS NULL
         AND length(trim(allow_review.purpose)) > 0
         AND length(trim(allow_review.collaboration_ref)) > 0
         AND now() >= allow_review.valid_from AND now() < allow_review.valid_until
    )
    AND NOT EXISTS (
      SELECT 1 FROM memory.memory_acl deny_review
       WHERE deny_review.item_id = memory_items.item_id
         AND deny_review.owner_principal_id = memory_items.owner_principal_id
         AND deny_review.subject_principal_id = memory.current_principal_id()
         AND deny_review.action = 'review' AND deny_review.effect = 'deny'
         AND deny_review.revoked_at IS NULL
         AND now() >= deny_review.valid_from AND now() < deny_review.valid_until
    )
  );

CREATE POLICY memory_learning_reviews_read_parties
  ON memory.memory_learning_reviews FOR SELECT
  USING (
    EXISTS (
      SELECT 1 FROM memory.memory_items item
       WHERE item.item_id = memory_learning_reviews.item_id
         AND item.owner_principal_id = memory_learning_reviews.owner_principal_id
         AND item.item_type = 'learning'
         AND (item.expires_at IS NULL OR item.expires_at > now())
         AND item.classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL')
    )
    AND (
      owner_principal_id = memory.current_principal_id()
      OR (reviewer_principal_id = memory.current_principal_id()
        AND EXISTS (
          SELECT 1 FROM memory.memory_acl grant_review
           WHERE grant_review.item_id = memory_learning_reviews.item_id
             AND grant_review.owner_principal_id = memory_learning_reviews.owner_principal_id
             AND grant_review.subject_principal_id = memory.current_principal_id()
             AND grant_review.action = 'review' AND grant_review.effect = 'allow'
             AND grant_review.revoked_at IS NULL
             AND length(trim(grant_review.purpose)) > 0
             AND length(trim(grant_review.collaboration_ref)) > 0
             AND now() >= grant_review.valid_from AND now() < grant_review.valid_until
        )
        AND NOT EXISTS (
          SELECT 1 FROM memory.memory_acl deny_review
           WHERE deny_review.item_id = memory_learning_reviews.item_id
             AND deny_review.owner_principal_id = memory_learning_reviews.owner_principal_id
             AND deny_review.subject_principal_id = memory.current_principal_id()
             AND deny_review.action = 'review' AND deny_review.effect = 'deny'
             AND deny_review.revoked_at IS NULL
             AND now() >= deny_review.valid_from AND now() < deny_review.valid_until
        ))
    )
  );
CREATE POLICY memory_learning_reviews_insert_reviewer
  ON memory.memory_learning_reviews FOR INSERT
  WITH CHECK (
    reviewer_principal_id = memory.current_principal_id()
    AND reviewer_principal_id <> owner_principal_id
    AND EXISTS (
      SELECT 1 FROM memory.memory_items item
       WHERE item.item_id = memory_learning_reviews.item_id
         AND item.owner_principal_id = memory_learning_reviews.owner_principal_id
         AND item.item_type = 'learning'
         AND (item.expires_at IS NULL OR item.expires_at > now())
         AND item.classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL')
         AND item.current_version_no = memory_learning_reviews.reviewed_version_no
    )
    AND EXISTS (
      SELECT 1 FROM memory.memory_acl allow_review
       WHERE allow_review.item_id = memory_learning_reviews.item_id
         AND allow_review.owner_principal_id = memory_learning_reviews.owner_principal_id
         AND allow_review.subject_principal_id = memory.current_principal_id()
         AND allow_review.action = 'review' AND allow_review.effect = 'allow'
         AND allow_review.revoked_at IS NULL
         AND length(trim(allow_review.purpose)) > 0
         AND length(trim(allow_review.collaboration_ref)) > 0
         AND now() >= allow_review.valid_from AND now() < allow_review.valid_until
    )
    AND NOT EXISTS (
      SELECT 1 FROM memory.memory_acl deny_review
       WHERE deny_review.item_id = memory_learning_reviews.item_id
         AND deny_review.owner_principal_id = memory_learning_reviews.owner_principal_id
         AND deny_review.subject_principal_id = memory.current_principal_id()
         AND deny_review.action = 'review' AND deny_review.effect = 'deny'
         AND deny_review.revoked_at IS NULL
         AND now() >= deny_review.valid_from AND now() < deny_review.valid_until
    )
  );

CREATE OR REPLACE FUNCTION memory.guard_learning_review_evidence()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE record_content jsonb; submitted_evidence_ids jsonb;
BEGIN
  SELECT version.content INTO record_content
    FROM memory.memory_items item
    JOIN memory.memory_item_versions version
      ON version.item_id = item.item_id
     AND version.owner_principal_id = item.owner_principal_id
     AND version.version_no = NEW.reviewed_version_no
   WHERE item.item_id = NEW.item_id
     AND item.owner_principal_id = NEW.owner_principal_id
     AND item.item_type = 'learning'
     AND item.current_version_no = NEW.reviewed_version_no;
  IF record_content IS NULL THEN
    RAISE EXCEPTION 'learning review must target the current learning version';
  END IF;
  IF NOT (record_content->'competencies' @> NEW.assessed_competencies) THEN
    RAISE EXCEPTION 'review competencies must belong to the learner record';
  END IF;
  SELECT coalesce(jsonb_agg(e.evidence->>'evidence_id'), '[]'::jsonb)
    INTO submitted_evidence_ids
    FROM jsonb_array_elements(coalesce(record_content->'evidence', '[]'::jsonb)) AS e(evidence);
  IF NOT (submitted_evidence_ids @> NEW.evidence_ids) THEN
    RAISE EXCEPTION 'review evidence must belong to the learner record';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER memory_learning_review_evidence_guard
  BEFORE INSERT ON memory.memory_learning_reviews
  FOR EACH ROW EXECUTE FUNCTION memory.guard_learning_review_evidence();

CREATE TRIGGER memory_learning_reviews_immutable
  BEFORE UPDATE OR DELETE ON memory.memory_learning_reviews
  FOR EACH ROW EXECUTE FUNCTION memory.reject_history_mutation();

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'memory_runtime_role') THEN
    RAISE EXCEPTION 'memory_runtime_role is missing; apply reviewed V1 role migration first';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'memory_migration_owner') THEN
    RAISE EXCEPTION 'memory_migration_owner is missing; apply reviewed V1 role migration first';
  END IF;
END $$;
ALTER TABLE memory.memory_idempotency_keys OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_learning_reviews OWNER TO memory_migration_owner;
ALTER FUNCTION memory.guard_learning_review_evidence() OWNER TO memory_migration_owner;
REVOKE ALL ON FUNCTION memory.guard_learning_review_evidence() FROM PUBLIC;
GRANT SELECT, INSERT ON memory.memory_idempotency_keys TO memory_runtime_role;
GRANT SELECT, INSERT ON memory.memory_learning_reviews TO memory_runtime_role;
REVOKE ALL ON memory.memory_idempotency_keys, memory.memory_learning_reviews FROM PUBLIC;

COMMIT;
