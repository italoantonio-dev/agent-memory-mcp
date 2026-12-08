-- Read-only post-migration checks; run after 001, 003, 004, and 005 in DEV.
DO $$
DECLARE bad integer;
BEGIN
  SELECT count(*) INTO bad FROM pg_roles
   WHERE rolname IN ('memory_migration_owner','memory_runtime_role',
                     'memory_runtime_login','memory_audit_role')
     AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole);
  IF bad <> 0 THEN RAISE EXCEPTION 'least-privilege role attribute check failed'; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_migration_owner' AND NOT rolcanlogin)
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_runtime_role' AND NOT rolcanlogin)
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_audit_role' AND NOT rolcanlogin)
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_runtime_login' AND rolcanlogin) THEN
    RAISE EXCEPTION 'expected login/group role shape missing';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='memory_migrator_login'
                 AND rolcanlogin AND NOT rolinherit AND NOT rolsuper
                 AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolbypassrls) THEN
    RAISE EXCEPTION 'migrator login role shape missing or unsafe';
  END IF;
  IF NOT pg_has_role('memory_runtime_login','memory_runtime_role','member') THEN
    RAISE EXCEPTION 'runtime login lacks runtime group membership';
  END IF;
  IF NOT pg_has_role('memory_migrator_login','memory_migration_owner','member') THEN
    RAISE EXCEPTION 'migrator login lacks controlled migration-owner membership';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                 WHERE n.nspname='memory' AND c.relname='memory_items'
                   AND c.relrowsecurity AND c.relforcerowsecurity) THEN
    RAISE EXCEPTION 'FORCE RLS missing on memory_items';
  END IF;
  SELECT count(*) INTO bad FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname='memory' AND c.relkind='r'
     AND c.relname IN ('memory_spaces','memory_items','memory_item_versions',
       'memory_experiences','memory_sources','memory_source_links','memory_acl',
       'audit_events','memory_share_proposals')
     AND c.relrowsecurity AND c.relforcerowsecurity;
  IF bad <> 9 THEN RAISE EXCEPTION 'FORCE RLS missing on one or more V1 tables'; END IF;
  IF has_table_privilege('memory_runtime_login','memory.memory_item_versions','UPDATE')
     OR has_table_privilege('memory_runtime_login','memory.memory_item_versions','DELETE')
     OR has_table_privilege('memory_runtime_login','memory.memory_item_versions','TRUNCATE')
     OR has_table_privilege('memory_runtime_login','memory.memory_items','DELETE')
     OR has_table_privilege('memory_runtime_login','memory.memory_acl','INSERT')
     OR has_table_privilege('memory_runtime_login','memory.memory_acl','UPDATE') THEN
    RAISE EXCEPTION 'runtime has a forbidden table privilege';
  END IF;
  IF NOT has_table_privilege('memory_audit_role','memory.audit_events','SELECT')
     OR has_table_privilege('memory_audit_role','memory.audit_events','INSERT') THEN
    RAISE EXCEPTION 'audit role is not read-only';
  END IF;
  IF NOT has_function_privilege('memory_runtime_login',
       'memory.current_principal_id()','EXECUTE') THEN
    RAISE EXCEPTION 'runtime cannot execute the RLS principal helper';
  END IF;
END $$;
SELECT 'MEMORY_V1_ROLES_CHECK_PASS' AS marker;
