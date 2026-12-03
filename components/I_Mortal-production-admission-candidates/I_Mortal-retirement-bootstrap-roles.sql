-- I_Mortal UNSELECTED retirement role bootstrap; no login or runtime activation.
BEGIN;
DO $$
BEGIN
 IF current_database()<>'i_mortal_native_enrollment' THEN RAISE EXCEPTION 'I_Mortal exact database required';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN ('i_mortal_retirement_owner','i_mortal_retirement_runtime'))
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname='i_mortal_enrollment_retirement_v1')
 THEN RAISE EXCEPTION 'I_Mortal retirement bootstrap conflict';END IF;
END $$;
CREATE ROLE i_mortal_retirement_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
CREATE ROLE i_mortal_retirement_runtime NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
-- No members, database privileges, login, password, credentials or VM attachment.
COMMIT;
