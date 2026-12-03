-- I_Mortal UNSELECTED read-only connection identity/privilege check.
-- Actual newly owned direct application connection BEFORE SET ROLE only.
-- TLS identity MUST already be verified independently before sending this SQL.
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog;
DO $$
DECLARE caller oid;runtime oid;target_schema oid;owner_role oid;checked oid;
 allowed oid[];
BEGIN
 IF current_user<>session_user OR current_database()<>'i_mortal_native_enrollment'
 THEN RAISE EXCEPTION 'I_Mortal direct retirement application login required';END IF;
 SELECT oid INTO STRICT caller FROM pg_catalog.pg_roles WHERE rolname=session_user;
 SELECT oid INTO STRICT runtime FROM pg_catalog.pg_roles WHERE rolname='i_mortal_retirement_runtime';
 SELECT oid,nspowner INTO STRICT target_schema,owner_role FROM pg_catalog.pg_namespace WHERE nspname='i_mortal_enrollment_retirement_v1';
 IF owner_role<>(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='i_mortal_retirement_owner')
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='i_mortal_retirement_owner')
  OR caller=runtime OR caller=owner_role OR runtime=owner_role
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE oid=caller AND
    (NOT rolcanlogin OR rolinherit OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE oid IN(runtime,owner_role) AND
    (rolcanlogin OR rolinherit OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member IN(runtime,owner_role))
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=caller AND admin_option)
  OR NOT pg_catalog.pg_has_role(caller,runtime,'SET')
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE oid NOT IN(caller,runtime) AND pg_catalog.pg_has_role(caller,oid,'MEMBER'))
 THEN RAISE EXCEPTION 'I_Mortal retirement least privilege roles required';END IF;
 IF current_setting('session_replication_role')<>'origin'
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE oid IN(caller,runtime) AND
   (pg_catalog.has_parameter_privilege(oid,'session_replication_role','SET')
    OR pg_catalog.has_parameter_privilege(oid,'session_replication_role','ALTER SYSTEM')))
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_db_role_setting d,LATERAL pg_catalog.unnest(d.setconfig) setting
   WHERE d.setrole IN(0,caller,runtime) AND d.setdatabase IN(0,(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database()))
    AND setting LIKE 'session_replication_role=%')
 THEN RAISE EXCEPTION 'I_Mortal retirement replication bypass forbidden';END IF;
 allowed:=ARRAY[
  'i_mortal_enrollment_retirement_v1.claim(bytea,bytea,bytea,bytea)'::regprocedure::oid,
  'i_mortal_enrollment_retirement_v1.advance(bytea,bytea,bytea,bytea,integer,bytea,bytea)'::regprocedure::oid,
  'i_mortal_enrollment_retirement_v1.read_phase(bytea,bytea,bytea,bytea,integer,bytea)'::regprocedure::oid];
 IF (SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace=target_schema)<>3
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE pronamespace=target_schema AND
   (proowner<>owner_role OR NOT prosecdef OR proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog','lock_timeout=1s']))
  OR (SELECT count(*) FROM pg_catalog.pg_class WHERE relnamespace=target_schema AND relkind='r')<>2
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_class WHERE relnamespace=target_schema AND relkind='r' AND relowner<>owner_role)
 THEN RAISE EXCEPTION 'I_Mortal retirement catalog shape denied';END IF;
 FOREACH checked IN ARRAY ARRAY[caller,runtime] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datdba IN(checked,owner_role))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspowner=checked)
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_class WHERE relowner=checked)
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE proowner=checked)
   OR pg_catalog.has_database_privilege(checked,current_database(),'CREATE')
   OR pg_catalog.has_database_privilege(checked,current_database(),'TEMP')
   OR pg_catalog.has_schema_privilege(checked,'public','CREATE')
   OR pg_catalog.has_schema_privilege(checked,target_schema,'CREATE')
   OR NOT pg_catalog.has_schema_privilege(checked,target_schema,'USAGE')
   OR pg_catalog.has_schema_privilege(checked,target_schema,'USAGE WITH GRANT OPTION')
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_class WHERE relnamespace=target_schema AND relkind='r' AND
    (pg_catalog.has_table_privilege(checked,oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
     OR pg_catalog.has_any_column_privilege(checked,oid,'SELECT,INSERT,UPDATE,REFERENCES')))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname='i_mortal_enrollment_reservation_v1'
    AND pg_catalog.has_schema_privilege(checked,n.oid,'USAGE'))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='i_mortal_enrollment_reservation_v1' AND pg_catalog.has_function_privilege(checked,p.oid,'EXECUTE'))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE pronamespace=target_schema AND pg_catalog.has_function_privilege(checked,oid,'EXECUTE WITH GRANT OPTION'))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE pronamespace=target_schema AND oid<>ALL(allowed) AND pg_catalog.has_function_privilege(checked,oid,'EXECUTE'))
  THEN RAISE EXCEPTION 'I_Mortal retirement owner or excess access forbidden';END IF;
 END LOOP;
 IF EXISTS(SELECT 1 FROM pg_catalog.unnest(allowed) f WHERE NOT pg_catalog.has_function_privilege(runtime,f,'EXECUTE'))
 THEN RAISE EXCEPTION 'I_Mortal retirement required function access missing';END IF;
END $$;
COMMIT;
-- Catalog shape/ACL only, NOT independently approved definition hashes,
-- attestation, TLS verification, current trust, checkpoint or context release.
