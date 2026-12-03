-- I_Mortal UNSELECTED exact reservation readback, no table/runtime grants.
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
CREATE FUNCTION I_Mortal_enrollment_reservation_v1.read_reserved(
 p_namespace bytea,p_account bytea,p_scope bytea,p_attempt bytea,
 p_runtime bytea,p_policy bytea,p_writer bigint,p_sequence bigint,p_head bytea)
RETURNS TABLE(authority_namespace bytea,account_digest bytea,scope_digest bytea,
 attempt_digest bytea,runtime_digest bytea,policy_digest bytea,writer_generation bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;zero_hash bytea:=decode(repeat('00',32),'hex');
BEGIN
 IF current_setting('transaction_isolation')<>'read committed'
  OR p_writer IS NULL OR p_writer<=0 OR p_sequence IS NULL
  OR p_sequence NOT BETWEEN 1 AND 9223372036854775806 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_account,p_scope,p_attempt,p_runtime,p_policy,p_head] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=zero_hash THEN RETURN;END IF;
 END LOOP;
 -- Return stored columns, not an echo of request arguments. Exact scope only.
 -- One statement snapshot binds row and partition. This does not prove commit
 -- acknowledgement, independent checkpoint acceptance or current native identity.
 RETURN QUERY SELECT v.authority_namespace,v.account_digest,v.scope_digest,
  v.attempt_digest,v.runtime_digest,v.policy_digest,v.writer_generation
 FROM I_Mortal_enrollment_reservation_v1.reservations v
 JOIN I_Mortal_enrollment_reservation_v1.partitions p
 ON p.authority_namespace=v.authority_namespace AND p.account_digest=v.account_digest
 WHERE v.authority_namespace=p_namespace AND v.account_digest=p_account
  AND v.scope_digest=p_scope AND v.attempt_digest=p_attempt
  AND v.runtime_digest=p_runtime AND v.policy_digest=p_policy
  AND v.writer_generation=p_writer AND p.writer_generation=p_writer
  AND p.checkpoint_sequence=p_sequence AND p.checkpoint_head=p_head
  AND p.checkpoint_sequence=p.attempt_count;
END $$;
REVOKE ALL ON FUNCTION I_Mortal_enrollment_reservation_v1.read_reserved(bytea,bytea,bytea,bytea,bytea,bytea,bigint,bigint,bytea) FROM PUBLIC;
-- No runtime grants. Accepted connector must use fixed bound parameters, admitted
-- identity, committed connection and independent checkpoint/currentness checks.
COMMIT;
