-- I_Mortal UNSELECTED durable enrollment reservation candidate.
-- Fresh disposable schema only; no migration execution or runtime grants.
BEGIN;
DO $$
DECLARE owner_role pg_catalog.pg_roles%ROWTYPE;
BEGIN
 SELECT * INTO STRICT owner_role FROM pg_catalog.pg_roles WHERE rolname=current_user;
 IF owner_role.rolcanlogin OR owner_role.rolinherit OR owner_role.rolsuper
  OR owner_role.rolbypassrls OR owner_role.rolcreaterole OR owner_role.rolcreatedb
  OR owner_role.rolreplication
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=owner_role.oid)
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=current_database() AND datdba=owner_role.oid)
 THEN RAISE EXCEPTION 'I_Mortal dedicated NOLOGIN NOINHERIT non-admin owner required'; END IF;
END $$;
CREATE SCHEMA I_Mortal_enrollment_reservation_v1;
REVOKE ALL ON SCHEMA I_Mortal_enrollment_reservation_v1 FROM PUBLIC;
CREATE TABLE I_Mortal_enrollment_reservation_v1.partitions (
 authority_namespace bytea NOT NULL CHECK(octet_length(authority_namespace)=32 AND authority_namespace<>decode(repeat('00',32),'hex')),
 account_digest bytea NOT NULL CHECK(octet_length(account_digest)=32 AND account_digest<>decode(repeat('00',32),'hex')),
 writer_generation bigint NOT NULL CHECK(writer_generation>0),
 maximum_attempts bigint NOT NULL CHECK(maximum_attempts BETWEEN 1 AND 1000000),
 attempt_count bigint NOT NULL DEFAULT 0 CHECK(attempt_count BETWEEN 0 AND maximum_attempts),
 PRIMARY KEY(authority_namespace,account_digest)
);
CREATE TABLE I_Mortal_enrollment_reservation_v1.reservations (
 authority_namespace bytea NOT NULL,
 account_digest bytea NOT NULL,
 scope_digest bytea NOT NULL CHECK(octet_length(scope_digest)=32 AND scope_digest<>decode(repeat('00',32),'hex')),
 attempt_digest bytea NOT NULL CHECK(octet_length(attempt_digest)=32 AND attempt_digest<>decode(repeat('00',32),'hex')),
 runtime_digest bytea NOT NULL CHECK(octet_length(runtime_digest)=32 AND runtime_digest<>decode(repeat('00',32),'hex')),
 policy_digest bytea NOT NULL CHECK(octet_length(policy_digest)=32 AND policy_digest<>decode(repeat('00',32),'hex')),
 writer_generation bigint NOT NULL CHECK(writer_generation>0),
 PRIMARY KEY(authority_namespace,attempt_digest),
 UNIQUE(authority_namespace,account_digest,scope_digest),
 FOREIGN KEY(authority_namespace,account_digest)
  REFERENCES I_Mortal_enrollment_reservation_v1.partitions
);
-- An outstanding reservation itself is the sticky uncertainty marker. No expiry,
-- reset, delete, release, adopted-head or administrative "clean" Boolean here.
CREATE FUNCTION I_Mortal_enrollment_reservation_v1.reserve(
 p_namespace bytea,p_account bytea,p_scope bytea,p_attempt bytea,
 p_runtime bytea,p_policy bytea,p_writer bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE partition_row I_Mortal_enrollment_reservation_v1.partitions%ROWTYPE;
 zero_hash bytea:=decode(repeat('00',32),'hex'); item bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed'
  OR p_writer IS NULL OR p_writer<=0 THEN RETURN 'denied'; END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_account,p_scope,p_attempt,p_runtime,p_policy] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=zero_hash THEN RETURN 'denied'; END IF;
 END LOOP;
 SELECT a.* INTO partition_row FROM I_Mortal_enrollment_reservation_v1.partitions a
 WHERE a.authority_namespace=p_namespace AND a.account_digest=p_account FOR UPDATE;
 IF NOT FOUND OR partition_row.writer_generation<>p_writer
  OR partition_row.attempt_count>=partition_row.maximum_attempts THEN RETURN 'denied'; END IF;
 INSERT INTO I_Mortal_enrollment_reservation_v1.reservations
 VALUES(p_namespace,p_account,p_scope,p_attempt,p_runtime,p_policy,p_writer)
 ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN 'denied'; END IF;
 UPDATE I_Mortal_enrollment_reservation_v1.partitions a
 SET attempt_count=attempt_count+1
 WHERE a.authority_namespace=p_namespace AND a.account_digest=p_account;
 RETURN 'reserved';
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA I_Mortal_enrollment_reservation_v1 FROM PUBLIC;
REVOKE ALL ON FUNCTION I_Mortal_enrollment_reservation_v1.reserve(bytea,bytea,bytea,bytea,bytea,bytea,bigint) FROM PUBLIC;
-- No runtime role grants. 'reserved' is SQL-local only, not durable commit,
-- independent checkpoint, native context admission or permission to execute.
COMMIT;
