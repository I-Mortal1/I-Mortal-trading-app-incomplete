-- I_Mortal UNSELECTED exact runtime schema grants; no login enrollment.
-- Only independently reviewed schema owner after exact migration acceptance.
BEGIN;
SET LOCAL search_path=pg_catalog;
SET LOCAL lock_timeout='1s';
SET LOCAL statement_timeout='5s';
DO $$
BEGIN
 IF current_database()<>'i_mortal_native_enrollment'
  OR current_user<>'i_mortal_enrollment_owner'
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles
   WHERE rolname='i_mortal_enrollment_runtime' AND NOT rolcanlogin
    AND NOT rolinherit AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
    AND NOT rolreplication AND NOT rolbypassrls)
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members
   WHERE member=(SELECT oid FROM pg_catalog.pg_roles
                 WHERE rolname='i_mortal_enrollment_runtime'))
 THEN RAISE EXCEPTION 'I_Mortal dedicated schema owner/runtime required'; END IF;
END $$;
GRANT USAGE ON SCHEMA i_mortal_enrollment_reservation_v1
 TO i_mortal_enrollment_runtime;
GRANT EXECUTE ON FUNCTION i_mortal_enrollment_reservation_v1.reserve_fenced(
 bytea,bytea,bytea,bytea,bytea,bytea,bigint,bigint,bytea)
 TO i_mortal_enrollment_runtime;
GRANT EXECUTE ON FUNCTION i_mortal_enrollment_reservation_v1.read_reserved(
 bytea,bytea,bytea,bytea,bytea,bytea,bigint,bigint,bytea)
 TO i_mortal_enrollment_runtime;
COMMIT;
