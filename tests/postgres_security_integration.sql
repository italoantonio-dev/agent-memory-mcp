\set ON_ERROR_STOP on
\echo 'ITAVEM Memory Service security integration: PostgreSQL DEV only; all test changes roll back'

BEGIN;

-- Fail closed on the wrong database, residual objects after the reported 001
-- rollback, role collision or insufficient authority.
DO $$
BEGIN
  IF current_database() <> 'itavem_dev' THEN
    RAISE EXCEPTION 'wrong database: expected itavem_dev, got %', current_database();
  END IF;
  IF to_regnamespace('memory') IS NOT NULL THEN
    RAISE EXCEPTION 'schema memory already exists; expected clean DEV after 001 rollback';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN
      ('memory_it_test_agent_a', 'memory_it_test_agent_b')) THEN
    RAISE EXCEPTION 'test role collision; inspect existing roles before retry';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = current_user
                  AND (rolsuper OR rolcreaterole)) THEN
    RAISE EXCEPTION 'runner needs CREATEROLE or superuser for transactional role fixtures';
  END IF;
  IF NOT has_database_privilege(current_user, current_database(), 'CREATE')
     AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper) THEN
    RAISE EXCEPTION 'runner also needs CREATE on itavem_dev to exercise migration 001';
  END IF;
END;
$$;

-- Recreate the reported baseline within this same transaction. The 001 DDL is
-- tested together with the proposed 003 policy delta; neither is committed.
\ir ../migrations/001_memory_foundation.sql

DO $$
DECLARE table_count integer; rls_count integer; forced_count integer; policy_count integer;
BEGIN
  SELECT count(*), count(*) FILTER (WHERE c.relrowsecurity),
         count(*) FILTER (WHERE c.relforcerowsecurity)
    INTO table_count, rls_count, forced_count
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'memory' AND c.relkind = 'r';
  SELECT count(*) INTO policy_count FROM pg_policies WHERE schemaname = 'memory';
  IF table_count <> 8 OR rls_count <> 8 OR forced_count <> 8 OR policy_count <> 20 THEN
    RAISE EXCEPTION 'unexpected 001 baseline: tables %, RLS %, FORCE RLS %, policies %',
      table_count, rls_count, forced_count, policy_count;
  END IF;
  IF EXISTS (SELECT 1 FROM memory.memory_items
             WHERE item_id::text LIKE '20000000-0000-0000-0000-%') THEN
    RAISE EXCEPTION 'synthetic fixture UUID collision; inspect DEV before retry';
  END IF;
END;
$$;
\echo 'PASS: migration 001 creates eight FORCE-RLS tables and 20 policies'

CREATE ROLE memory_it_test_agent_a NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE memory_it_test_agent_b NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
GRANT memory_it_test_agent_a TO CURRENT_USER WITH SET TRUE, INHERIT FALSE, ADMIN FALSE;
GRANT memory_it_test_agent_b TO CURRENT_USER WITH SET TRUE, INHERIT FALSE, ADMIN FALSE;

-- Test roles receive broad table DML only inside this rolled-back test, so the
-- assertions exercise RLS/constraints/triggers rather than privilege absence.
GRANT USAGE ON SCHEMA memory TO memory_it_test_agent_a, memory_it_test_agent_b;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA memory
  TO memory_it_test_agent_a, memory_it_test_agent_b;

DO $$
DECLARE n integer;
BEGIN
  SELECT count(*) INTO n FROM pg_roles
  WHERE rolname IN ('memory_it_test_agent_a', 'memory_it_test_agent_b')
    AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcanlogin;
  IF n <> 2 THEN RAISE EXCEPTION 'test actors are not both NOLOGIN/NOSUPERUSER/NOBYPASSRLS'; END IF;
END;
$$;
\echo 'PASS: both synthetic actor roles are NOLOGIN, NOSUPERUSER and NOBYPASSRLS'

-- Test-only principal context: this emulates the trusted service's transaction
-- context. It does NOT prove IdP authentication or prevent direct GUC spoofing.
SET LOCAL ROLE memory_it_test_agent_a;
SELECT set_config('app.principal_id', 'agent-a-fixture', true);
INSERT INTO memory.memory_spaces(space_id, owner_principal_id, space_type, classification)
VALUES ('10000000-0000-0000-0000-000000000001', 'agent-a-fixture', 'agent_specialized', 'INTERNAL');
INSERT INTO memory.memory_items(item_id, space_id, owner_principal_id, item_type, classification,
  created_by_principal_id, expires_at)
VALUES
 ('20000000-0000-0000-0000-000000000001','10000000-0000-0000-0000-000000000001','agent-a-fixture','knowledge','INTERNAL','agent-a-fixture',NULL),
 ('20000000-0000-0000-0000-000000000002','10000000-0000-0000-0000-000000000001','agent-a-fixture','knowledge','INTERNAL','agent-a-fixture',NULL),
 ('20000000-0000-0000-0000-000000000003','10000000-0000-0000-0000-000000000001','agent-a-fixture','knowledge','INTERNAL','agent-a-fixture',NULL),
 ('20000000-0000-0000-0000-000000000004','10000000-0000-0000-0000-000000000001','agent-a-fixture','knowledge','INTERNAL','agent-a-fixture',NULL),
 ('20000000-0000-0000-0000-000000000005','10000000-0000-0000-0000-000000000001','agent-a-fixture','knowledge','RESTRICTED','agent-a-fixture',NULL),
 ('20000000-0000-0000-0000-000000000006','10000000-0000-0000-0000-000000000001','agent-a-fixture','knowledge','SECRET_REFERENCE','agent-a-fixture',NULL),
 ('20000000-0000-0000-0000-000000000007','10000000-0000-0000-0000-000000000001','agent-a-fixture','knowledge','CONFIDENTIAL','agent-a-fixture',NULL);
INSERT INTO memory.memory_item_versions(version_id,item_id,owner_principal_id,version_no,title,content,
  content_sha256,change_reason,created_by_principal_id)
VALUES ('30000000-0000-0000-0000-000000000001','20000000-0000-0000-0000-000000000001','agent-a-fixture',1,
  'synthetic shared title','{"text":"synthetic-only shared marker"}',repeat('a',64),'fixture seed','agent-a-fixture'),
 ('30000000-0000-0000-0000-000000000002','20000000-0000-0000-0000-000000000005','agent-a-fixture',1,
  'synthetic restricted title','{"text":"synthetic-only restricted marker"}',repeat('b',64),'fixture seed','agent-a-fixture');
INSERT INTO memory.memory_sources(source_id,owner_principal_id,source_type,source_title,classification,created_by_principal_id)
VALUES
 ('40000000-0000-0000-0000-000000000001','agent-a-fixture','other','synthetic shared source','INTERNAL','agent-a-fixture'),
 ('40000000-0000-0000-0000-000000000002','agent-a-fixture','other','synthetic restricted source','RESTRICTED','agent-a-fixture');
INSERT INTO memory.memory_source_links(source_link_id,version_id,item_id,owner_principal_id,source_id,relationship)
VALUES
 ('50000000-0000-0000-0000-000000000001','30000000-0000-0000-0000-000000000001','20000000-0000-0000-0000-000000000001','agent-a-fixture','40000000-0000-0000-0000-000000000001','supports'),
 ('50000000-0000-0000-0000-000000000002','30000000-0000-0000-0000-000000000002','20000000-0000-0000-0000-000000000005','agent-a-fixture','40000000-0000-0000-0000-000000000002','supports');
INSERT INTO memory.memory_experiences(experience_id,item_id,version_id,owner_principal_id,experience_type,occurred_at,outcome,created_by_principal_id)
VALUES ('60000000-0000-0000-0000-000000000001','20000000-0000-0000-0000-000000000001','30000000-0000-0000-0000-000000000001','agent-a-fixture','synthetic_test',now(),'{}','agent-a-fixture');
INSERT INTO memory.audit_events(audit_event_id,actor_principal_id,action,resource_type,resource_id,outcome,reason_code,metadata)
VALUES ('70000000-0000-0000-0000-000000000001','agent-a-fixture','fixture_seed','memory_item','20000000-0000-0000-0000-000000000001','recorded','synthetic_fixture','{}');
INSERT INTO memory.memory_acl(acl_id,item_id,owner_principal_id,subject_principal_id,action,effect,purpose,
  collaboration_ref,valid_from,valid_until,grantor_principal_id)
VALUES
 ('80000000-0000-0000-0000-000000000001','20000000-0000-0000-0000-000000000001','agent-a-fixture','agent-b-fixture','read','allow','synthetic review','fixture-shared',now()-interval '1 minute',now()+interval '1 hour','agent-a-fixture'),
 ('80000000-0000-0000-0000-000000000002','20000000-0000-0000-0000-000000000002','agent-a-fixture','agent-b-fixture','read','allow','synthetic review','fixture-deny',now()-interval '1 minute',now()+interval '1 hour','agent-a-fixture'),
 ('80000000-0000-0000-0000-000000000003','20000000-0000-0000-0000-000000000002','agent-a-fixture','agent-b-fixture','read','deny','synthetic deny','fixture-deny',now()-interval '1 minute',now()+interval '1 hour','agent-a-fixture'),
 ('80000000-0000-0000-0000-000000000004','20000000-0000-0000-0000-000000000003','agent-a-fixture','agent-b-fixture','read','allow','synthetic revocation','fixture-revoke',now()-interval '1 minute',now()+interval '1 hour','agent-a-fixture'),
 ('80000000-0000-0000-0000-000000000005','20000000-0000-0000-0000-000000000004','agent-a-fixture','agent-b-fixture','read','allow','synthetic expired grant','fixture-expired',now()-interval '2 days',now()-interval '1 day','agent-a-fixture'),
 ('80000000-0000-0000-0000-000000000006','20000000-0000-0000-0000-000000000005','agent-a-fixture','agent-b-fixture','read','allow','synthetic restricted attempt','fixture-restricted',now()-interval '1 minute',now()+interval '1 hour','agent-a-fixture'),
 ('80000000-0000-0000-0000-000000000007','20000000-0000-0000-0000-000000000006','agent-a-fixture','agent-b-fixture','read','allow','synthetic secret attempt','fixture-secret',now()-interval '1 minute',now()+interval '1 hour','agent-a-fixture');
RESET ROLE;

SET LOCAL ROLE memory_it_test_agent_b;
SELECT set_config('app.principal_id', 'agent-b-fixture', true);
INSERT INTO memory.memory_spaces(space_id, owner_principal_id, space_type, classification)
VALUES ('10000000-0000-0000-0000-000000000002', 'agent-b-fixture', 'agent_specialized', 'INTERNAL');
INSERT INTO memory.memory_items(item_id, space_id, owner_principal_id, item_type, classification, created_by_principal_id)
VALUES ('20000000-0000-0000-0000-000000000008','10000000-0000-0000-0000-000000000002','agent-b-fixture','knowledge','INTERNAL','agent-b-fixture');
RESET ROLE;

-- Confirm the known 001 policy gaps using synthetic rows before the candidate
-- delta: the allow-only predicate exposes the item with an active deny and
-- allows a grant to expose restricted material. This is a deliberate test
-- assertion, not accepted behavior.
SET LOCAL ROLE memory_it_test_agent_b;
SELECT set_config('app.principal_id', 'agent-b-fixture', true);
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM memory.memory_items WHERE item_id='20000000-0000-0000-0000-000000000002')
     OR NOT EXISTS (SELECT 1 FROM memory.memory_items WHERE item_id='20000000-0000-0000-0000-000000000005')
     OR NOT EXISTS (SELECT 1 FROM memory.memory_items WHERE item_id='20000000-0000-0000-0000-000000000006') THEN
    RAISE EXCEPTION 'baseline 001 differs from the reviewed policy gap; inspect before running candidate test';
  END IF;
END;
$$;
RESET ROLE;
\echo 'CONFIRMED: baseline 001 synthetic fixture reproduces deny/classification visibility gaps'

-- Apply the proposed policy delta only inside this transaction, after fixtures
-- have been loaded under 001. It is not committed.
\ir ../migrations/003_security_hardening.sql
DO $$
DECLARE table_count integer; rls_count integer; forced_count integer; policy_count integer;
BEGIN
  SELECT count(*), count(*) FILTER (WHERE c.relrowsecurity),
         count(*) FILTER (WHERE c.relforcerowsecurity)
    INTO table_count, rls_count, forced_count
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='memory' AND c.relkind='r';
  SELECT count(*) INTO policy_count FROM pg_policies WHERE schemaname='memory';
  IF table_count <> 8 OR rls_count <> 8 OR forced_count <> 8 OR policy_count <> 20 THEN
    RAISE EXCEPTION 'hardening changed baseline structure unexpectedly: %, %, %, %',
      table_count, rls_count, forced_count, policy_count;
  END IF;
END;
$$;
\echo 'PASS: candidate policy delta preserves eight FORCE-RLS tables and 20 policy rows'

-- Isolated reads: B sees their own row and two explicitly shared A items (one
-- is the revocation fixture), but none of A's other items. Shares are read-only.
SET LOCAL ROLE memory_it_test_agent_b;
SELECT set_config('app.principal_id', 'agent-b-fixture', true);
DO $$
DECLARE n integer;
BEGIN
  SELECT count(*) INTO n FROM memory.memory_items WHERE owner_principal_id='agent-b-fixture';
  IF n <> 1 THEN RAISE EXCEPTION 'B own item count expected 1, got %', n; END IF;
  SELECT count(*) INTO n FROM memory.memory_items WHERE owner_principal_id='agent-a-fixture';
  IF n <> 2 THEN RAISE EXCEPTION 'B should see the active share plus the revocation fixture before revocation, got %', n; END IF;
  IF NOT EXISTS (SELECT 1 FROM memory.memory_items WHERE item_id='20000000-0000-0000-0000-000000000001') THEN
    RAISE EXCEPTION 'active explicit share was not visible';
  END IF;
  SELECT count(*) INTO n FROM memory.memory_item_versions WHERE item_id='20000000-0000-0000-0000-000000000001';
  IF n <> 1 THEN RAISE EXCEPTION 'shared version not visible'; END IF;
  SELECT count(*) INTO n FROM memory.memory_source_links WHERE item_id='20000000-0000-0000-0000-000000000001';
  IF n <> 1 THEN RAISE EXCEPTION 'shared source link not visible'; END IF;
  SELECT count(*) INTO n FROM memory.memory_sources WHERE source_id='40000000-0000-0000-0000-000000000001';
  IF n <> 1 THEN RAISE EXCEPTION 'shared source metadata not visible'; END IF;
  SELECT count(*) INTO n FROM memory.memory_experiences WHERE item_id='20000000-0000-0000-0000-000000000001';
  IF n <> 1 THEN RAISE EXCEPTION 'shared experience not visible'; END IF;
  SELECT count(*) INTO n FROM memory.audit_events WHERE resource_id='20000000-0000-0000-0000-000000000001';
  IF n <> 0 THEN RAISE EXCEPTION 'A audit event leaked to B'; END IF;
END;
$$;
\echo 'PASS: per-agent isolation; explicit item shares expose only authorized items and linked history'

DO $$
DECLARE n integer;
BEGIN
  SELECT count(*) INTO n FROM memory.memory_items WHERE item_id='20000000-0000-0000-0000-000000000002';
  IF n <> 0 THEN RAISE EXCEPTION 'active explicit deny did not override allow'; END IF;
  SELECT count(*) INTO n FROM memory.memory_items WHERE item_id='20000000-0000-0000-0000-000000000004';
  IF n <> 0 THEN RAISE EXCEPTION 'expired ACL grant authorized read'; END IF;
  SELECT count(*) INTO n FROM memory.memory_items WHERE item_id IN
    ('20000000-0000-0000-0000-000000000005','20000000-0000-0000-0000-000000000006');
  IF n <> 0 THEN RAISE EXCEPTION 'restricted/secret classification authorized read'; END IF;
  SELECT count(*) INTO n FROM memory.memory_sources WHERE source_id='40000000-0000-0000-0000-000000000002';
  IF n <> 0 THEN RAISE EXCEPTION 'restricted source metadata leaked'; END IF;
  UPDATE memory.memory_items SET validation_state='validated'
    WHERE item_id='20000000-0000-0000-0000-000000000001';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'read-only collaborator updated shared item'; END IF;
END;
$$;
\echo 'PASS: explicit deny, expired grants, restricted classes and collaborator write denial'
RESET ROLE;

-- Owner A revokes its active grant. Unrevocation and editing the ACL row are
-- expected to fail due the one-way revocation trigger.
SET LOCAL ROLE memory_it_test_agent_a;
SELECT set_config('app.principal_id', 'agent-a-fixture', true);
DO $$
DECLARE n integer;
BEGIN
  UPDATE memory.memory_acl SET revoked_at=now()
  WHERE acl_id='80000000-0000-0000-0000-000000000004';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION 'owner revocation did not update exactly one ACL row'; END IF;
END;
$$;
DO $$
DECLARE blocked boolean := false; msg text;
BEGIN
  BEGIN
    UPDATE memory.memory_acl SET revoked_at=NULL
    WHERE acl_id='80000000-0000-0000-0000-000000000004';
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT;
    IF msg = 'ACL rows are immutable except one-way revocation' THEN blocked := true; ELSE RAISE; END IF;
  END;
  IF NOT blocked THEN RAISE EXCEPTION 'revoked ACL row was reactivated'; END IF;
END;
$$;
RESET ROLE;

SET LOCAL ROLE memory_it_test_agent_b;
SELECT set_config('app.principal_id', 'agent-b-fixture', true);
DO $$
DECLARE n integer;
BEGIN
  SELECT count(*) INTO n FROM memory.memory_items WHERE item_id='20000000-0000-0000-0000-000000000003';
  IF n <> 0 THEN RAISE EXCEPTION 'revoked grant still authorizes read'; END IF;
END;
$$;
RESET ROLE;
\echo 'PASS: owner revocation immediately removes collaborator read access'

-- Owner cannot access restricted/secret material either, and classification may
-- only move upward. Catch only the expected trigger error, never a generic failure.
SET LOCAL ROLE memory_it_test_agent_a;
SELECT set_config('app.principal_id', 'agent-a-fixture', true);
DO $$
DECLARE n integer; blocked boolean := false; msg text; denied_inserts integer := 0;
BEGIN
  SELECT count(*) INTO n FROM memory.memory_items WHERE item_id IN
    ('20000000-0000-0000-0000-000000000005','20000000-0000-0000-0000-000000000006');
  IF n <> 0 THEN RAISE EXCEPTION 'owner read restricted/secret item'; END IF;
  BEGIN
    UPDATE memory.memory_items SET classification='INTERNAL'
      WHERE item_id='20000000-0000-0000-0000-000000000007';
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT;
    IF msg = 'classification cannot be lowered' THEN blocked := true; ELSE RAISE; END IF;
  END;
  IF NOT blocked THEN RAISE EXCEPTION 'classification downgrade was not rejected by guard'; END IF;

  BEGIN
    INSERT INTO memory.memory_item_versions(version_id,item_id,owner_principal_id,version_no,title,content,
      content_sha256,change_reason,created_by_principal_id)
    VALUES ('30000000-0000-0000-0000-000000000003','20000000-0000-0000-0000-000000000005',
      'agent-a-fixture',2,'blocked restricted child','{}',repeat('c',64),'negative fixture','agent-a-fixture');
  EXCEPTION WHEN insufficient_privilege THEN denied_inserts := denied_inserts + 1;
  END;
  BEGIN
    INSERT INTO memory.memory_acl(acl_id,item_id,owner_principal_id,subject_principal_id,action,effect,purpose,
      collaboration_ref,valid_from,valid_until,grantor_principal_id)
    VALUES ('80000000-0000-0000-0000-000000000008','20000000-0000-0000-0000-000000000005',
      'agent-a-fixture','agent-b-fixture','read','allow','blocked restricted share','fixture-blocked',
      now()-interval '1 minute',now()+interval '1 hour','agent-a-fixture');
  EXCEPTION WHEN insufficient_privilege THEN denied_inserts := denied_inserts + 1;
  END;
  BEGIN
    INSERT INTO memory.memory_sources(source_id,owner_principal_id,source_type,source_title,classification,created_by_principal_id)
    VALUES ('40000000-0000-0000-0000-000000000003','agent-a-fixture','other','blocked restricted source','RESTRICTED','agent-a-fixture');
  EXCEPTION WHEN insufficient_privilege THEN denied_inserts := denied_inserts + 1;
  END;
  IF denied_inserts <> 3 THEN RAISE EXCEPTION 'expected RLS to reject 3 restricted-class inserts, got %', denied_inserts; END IF;
END;
$$;
\echo 'PASS: owner restricted-read denial, restricted writes, and classification downgrade rejection'

-- UPDATE/DELETE must either be hidden by absence of write policies (zero rows)
-- or fail at an installed append-only trigger. Any changed history row fails.
DO $$
DECLARE changed integer; blocked boolean; msg text;
BEGIN
  blocked := false; changed := 0;
  BEGIN
    UPDATE memory.memory_item_versions SET title='tampered'
      WHERE version_id='30000000-0000-0000-0000-000000000001';
    GET DIAGNOSTICS changed = ROW_COUNT;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT;
    IF msg = 'immutable history table: memory_item_versions' THEN blocked := true; ELSE RAISE; END IF;
  END;
  IF NOT blocked AND changed <> 0 THEN RAISE EXCEPTION 'version history UPDATE changed a row'; END IF;

  blocked := false; changed := 0;
  BEGIN
    DELETE FROM memory.memory_item_versions WHERE version_id='30000000-0000-0000-0000-000000000001';
    GET DIAGNOSTICS changed = ROW_COUNT;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT;
    IF msg = 'immutable history table: memory_item_versions' THEN blocked := true; ELSE RAISE; END IF;
  END;
  IF NOT blocked AND changed <> 0 THEN RAISE EXCEPTION 'version history DELETE changed a row'; END IF;

  blocked := false; changed := 0;
  BEGIN
    UPDATE memory.audit_events SET reason_code='tampered'
      WHERE audit_event_id='70000000-0000-0000-0000-000000000001';
    GET DIAGNOSTICS changed = ROW_COUNT;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT;
    IF msg = 'immutable history table: audit_events' THEN blocked := true; ELSE RAISE; END IF;
  END;
  IF NOT blocked AND changed <> 0 THEN RAISE EXCEPTION 'audit history UPDATE changed a row'; END IF;

  blocked := false; changed := 0;
  BEGIN
    DELETE FROM memory.audit_events WHERE audit_event_id='70000000-0000-0000-0000-000000000001';
    GET DIAGNOSTICS changed = ROW_COUNT;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT;
    IF msg = 'immutable history table: audit_events' THEN blocked := true; ELSE RAISE; END IF;
  END;
  IF NOT blocked AND changed <> 0 THEN RAISE EXCEPTION 'audit history DELETE changed a row'; END IF;
END;
$$;
\echo 'PASS: version and audit history cannot be updated or deleted by agent A'
RESET ROLE;

-- The candidate policy delta, roles, membership grants, privileges and all test
-- fixtures are rolled back explicitly on success. psql ON_ERROR_STOP plus
-- connection close rolls back the open transaction automatically on any failure.
ROLLBACK;
DO $$
BEGIN
  IF current_database() <> 'itavem_dev'
     OR to_regnamespace('memory') IS NOT NULL
     OR to_regrole('memory_it_test_agent_a') IS NOT NULL
     OR to_regrole('memory_it_test_agent_b') IS NOT NULL THEN
    RAISE EXCEPTION 'rollback left schema or test roles behind';
  END IF;
END;
$$;
\echo 'PASS: rollback left no schema or test roles behind'
SELECT true AS rollback_confirmed;
