-- I_Mortal UNSELECTED dedicated enrollment bootstrap; never an app/model query.
-- Trusted separately approved bootstrap operator only, fresh target database.
-- No login/password/token, grants to existing accounts or application activation.
BEGIN;
SET LOCAL search_path=pg_catalog;
SET LOCAL lock_timeout='1s';
SET LOCAL statement_timeout='5s';
DO $$
BEGIN
 IF current_database()<>'i_mortal_native_enrollment'
 THEN RAISE EXCEPTION 'I_Mortal dedicated fresh database required'; END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN(
  'i_mortal_enrollment_database_owner','i_mortal_enrollment_owner',
  'i_mortal_enrollment_runtime'))
 THEN RAISE EXCEPTION 'I_Mortal existing bootstrap role conflict'; END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_namespace
  WHERE nspname NOT IN('pg_catalog','information_schema','public')
    AND nspname !~ '^pg_')
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public')
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='public')
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname<>'plpgsql')
 THEN RAISE EXCEPTION 'I_Mortal nonempty bootstrap target denied'; END IF;
END $$;

CREATE ROLE i_mortal_enrollment_database_owner
 NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE i_mortal_enrollment_owner
 NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE i_mortal_enrollment_runtime
 NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON DATABASE i_mortal_native_enrollment FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
COMMIT;
