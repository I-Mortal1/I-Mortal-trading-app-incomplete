-- I_Mortal UNSELECTED exact retirement grants; no login/membership/admission.
BEGIN;
DO $$
DECLARE runtime_role pg_catalog.pg_roles%ROWTYPE;owner_role pg_catalog.pg_roles%ROWTYPE;
BEGIN
 IF current_database()<>'i_mortal_native_enrollment' OR current_user<>'i_mortal_retirement_owner' THEN RAISE EXCEPTION 'I_Mortal exact retirement owner required';END IF;
 SELECT * INTO STRICT owner_role FROM pg_catalog.pg_roles WHERE rolname=current_user;
 SELECT * INTO STRICT runtime_role FROM pg_catalog.pg_roles WHERE rolname='i_mortal_retirement_runtime';
 IF owner_role.rolcanlogin OR owner_role.rolinherit OR owner_role.rolsuper OR owner_role.rolbypassrls
  OR owner_role.rolcreaterole OR owner_role.rolcreatedb OR owner_role.rolreplication
  OR runtime_role.rolcanlogin OR runtime_role.rolinherit OR runtime_role.rolsuper OR runtime_role.rolbypassrls
  OR runtime_role.rolcreaterole OR runtime_role.rolcreatedb OR runtime_role.rolreplication
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member IN(owner_role.oid,runtime_role.oid) OR roleid=runtime_role.oid)
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=current_database() AND datdba IN(owner_role.oid,runtime_role.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname='i_mortal_enrollment_retirement_v1' AND nspowner=owner_role.oid)
  OR (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='i_mortal_enrollment_retirement_v1')<>3
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='i_mortal_enrollment_retirement_v1' AND p.proowner<>owner_role.oid)
 THEN RAISE EXCEPTION 'I_Mortal retirement role isolation required';END IF;
END $$;
GRANT USAGE ON SCHEMA I_Mortal_enrollment_retirement_v1 TO i_mortal_retirement_runtime;
GRANT EXECUTE ON FUNCTION I_Mortal_enrollment_retirement_v1.claim(bytea,bytea,bytea,bytea) TO i_mortal_retirement_runtime;
GRANT EXECUTE ON FUNCTION I_Mortal_enrollment_retirement_v1.advance(bytea,bytea,bytea,bytea,integer,bytea,bytea) TO i_mortal_retirement_runtime;
GRANT EXECUTE ON FUNCTION I_Mortal_enrollment_retirement_v1.read_phase(bytea,bytea,bytea,bytea,integer,bytea) TO i_mortal_retirement_runtime;
-- No table/DDL/raw enrollment functions, grant option, role membership or login.
COMMIT;
