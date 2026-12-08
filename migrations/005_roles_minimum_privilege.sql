-- Operator-run role setup. Run as the DEV database administrator after 004.
-- LOGIN roles have no password here; set credentials out of band from a secret manager.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_migration_owner') THEN
    CREATE ROLE memory_migration_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_runtime_role') THEN
    CREATE ROLE memory_runtime_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_audit_role') THEN
    CREATE ROLE memory_audit_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_migrator_login') THEN
    CREATE ROLE memory_migrator_login LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD NULL;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_runtime_login') THEN
    CREATE ROLE memory_runtime_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS PASSWORD NULL;
  END IF;
END $$;

DO $$
DECLARE bad integer;
BEGIN
  SELECT count(*) INTO bad FROM pg_roles
   WHERE rolname IN ('memory_migration_owner','memory_runtime_role','memory_audit_role')
     AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls);
  IF bad <> 0 THEN RAISE EXCEPTION 'existing group role has unsafe attributes'; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_runtime_login'
                 AND rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
                 AND NOT rolcreaterole AND NOT rolbypassrls) THEN
    RAISE EXCEPTION 'runtime login has unsafe or incompatible attributes';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_migrator_login'
                 AND rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
                 AND NOT rolcreaterole AND NOT rolbypassrls AND NOT rolinherit) THEN
    RAISE EXCEPTION 'migrator login has unsafe or incompatible attributes';
  END IF;
  SELECT count(*) INTO bad FROM pg_auth_members m
    JOIN pg_roles r ON r.oid=m.roleid
    JOIN pg_roles u ON u.oid=m.member
   WHERE u.rolname='memory_runtime_login' AND r.rolname <> 'memory_runtime_role';
  IF bad <> 0 THEN RAISE EXCEPTION 'runtime login has unexpected role memberships'; END IF;
  SELECT count(*) INTO bad FROM pg_auth_members m
    JOIN pg_roles r ON r.oid=m.roleid
    JOIN pg_roles u ON u.oid=m.member
   WHERE u.rolname='memory_migrator_login' AND r.rolname <> 'memory_migration_owner';
  IF bad <> 0 THEN RAISE EXCEPTION 'migrator login has unexpected role memberships'; END IF;
END $$;

GRANT memory_runtime_role TO memory_runtime_login;
GRANT memory_migration_owner TO memory_migrator_login WITH SET TRUE, INHERIT FALSE;

ALTER SCHEMA memory OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_spaces OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_items OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_item_versions OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_experiences OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_sources OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_source_links OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_acl OWNER TO memory_migration_owner;
ALTER TABLE memory.audit_events OWNER TO memory_migration_owner;
ALTER TABLE memory.memory_share_proposals OWNER TO memory_migration_owner;
ALTER FUNCTION memory.current_principal_id() OWNER TO memory_migration_owner;
ALTER FUNCTION memory.reject_history_mutation() OWNER TO memory_migration_owner;
ALTER FUNCTION memory.guard_memory_item_update() OWNER TO memory_migration_owner;
ALTER FUNCTION memory.guard_acl_revocation() OWNER TO memory_migration_owner;
ALTER FUNCTION memory.raise_item_classification_from_source() OWNER TO memory_migration_owner;

GRANT USAGE ON SCHEMA memory TO memory_runtime_role, memory_audit_role;
GRANT SELECT, INSERT ON memory.memory_spaces TO memory_runtime_role;
GRANT SELECT, INSERT, UPDATE ON memory.memory_items TO memory_runtime_role;
GRANT SELECT, INSERT ON memory.memory_item_versions TO memory_runtime_role;
GRANT SELECT, INSERT ON memory.memory_experiences TO memory_runtime_role;
GRANT SELECT, INSERT ON memory.memory_sources TO memory_runtime_role;
GRANT SELECT, INSERT ON memory.memory_source_links TO memory_runtime_role;
GRANT SELECT ON memory.memory_acl TO memory_runtime_role;
GRANT INSERT ON memory.audit_events TO memory_runtime_role;
GRANT SELECT, INSERT ON memory.memory_share_proposals TO memory_runtime_role;
GRANT SELECT ON memory.audit_events TO memory_audit_role;

-- The audit role gets read-only visibility and cannot masquerade as an agent.
CREATE POLICY memory_audit_read_auditor ON memory.audit_events FOR SELECT
  TO memory_audit_role USING (true);

REVOKE ALL ON SCHEMA memory FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA memory FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA memory FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA memory FROM PUBLIC;

-- RLS policies call current_principal_id() in the caller's context. After the
-- blanket REVOKE above, runtime/audit still need EXECUTE on this helper; it only
-- reads the transaction-local GUC and does not authenticate anyone.
GRANT EXECUTE ON FUNCTION memory.current_principal_id() TO memory_runtime_role, memory_audit_role;

-- Deliberately no DELETE, TRUNCATE, DDL, role membership, ACL writes, or BYPASSRLS
-- for the runtime login. Ensure the login has no memberships other than runtime.
