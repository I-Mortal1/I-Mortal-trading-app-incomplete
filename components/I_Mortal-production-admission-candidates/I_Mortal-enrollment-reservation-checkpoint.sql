-- I_Mortal UNSELECTED checkpoint expectation extension; fresh empty schema only.
-- Existing populated partitions deliberately cannot acquire guessed defaults.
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
ALTER TABLE I_Mortal_enrollment_reservation_v1.partitions
 ADD COLUMN checkpoint_sequence bigint NOT NULL CHECK(checkpoint_sequence BETWEEN 0 AND 9223372036854775806),
 ADD COLUMN checkpoint_head bytea NOT NULL CHECK(octet_length(checkpoint_head)=32 AND checkpoint_head<>decode(repeat('00',32),'hex'));
CREATE FUNCTION I_Mortal_enrollment_reservation_v1.reserve_fenced(
 p_namespace bytea,p_account bytea,p_scope bytea,p_attempt bytea,
 p_runtime bytea,p_policy bytea,p_writer bigint,p_expected_sequence bigint,p_expected_head bytea)
RETURNS TABLE(decision text,checkpoint_sequence bigint,checkpoint_head bytea,generation bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE before_state I_Mortal_enrollment_reservation_v1.partitions%ROWTYPE;
 after_state I_Mortal_enrollment_reservation_v1.partitions%ROWTYPE;
 result_status text;next_sequence bigint;next_head bytea;item bytea;
 zero_hash bytea:=decode(repeat('00',32),'hex');
BEGIN
 IF current_setting('transaction_isolation')<>'read committed'
  OR p_writer IS NULL OR p_writer<=0
  OR p_expected_sequence IS NULL OR p_expected_sequence NOT BETWEEN 0 AND 9223372036854775805
 THEN RETURN QUERY SELECT 'denied'::text,NULL::bigint,NULL::bytea,NULL::bigint;RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_account,p_scope,p_attempt,p_runtime,p_policy,p_expected_head] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=zero_hash THEN
   RETURN QUERY SELECT 'denied'::text,NULL::bigint,NULL::bytea,NULL::bigint;RETURN;
  END IF;
 END LOOP;
 SELECT a.* INTO before_state FROM I_Mortal_enrollment_reservation_v1.partitions a
 WHERE a.authority_namespace=p_namespace AND a.account_digest=p_account FOR UPDATE;
 IF NOT FOUND OR before_state.writer_generation<>p_writer
  OR before_state.checkpoint_sequence<>before_state.attempt_count
  OR before_state.checkpoint_sequence<>p_expected_sequence
  OR before_state.checkpoint_head<>p_expected_head
 THEN RETURN QUERY SELECT 'denied'::text,NULL::bigint,NULL::bytea,NULL::bigint;RETURN;END IF;
 result_status:=I_Mortal_enrollment_reservation_v1.reserve(
  p_namespace,p_account,p_scope,p_attempt,p_runtime,p_policy,p_writer);
 SELECT a.* INTO STRICT after_state FROM I_Mortal_enrollment_reservation_v1.partitions a
 WHERE a.authority_namespace=p_namespace AND a.account_digest=p_account;
 IF after_state.writer_generation<>before_state.writer_generation
  OR after_state.checkpoint_sequence<>before_state.checkpoint_sequence
  OR after_state.checkpoint_head<>before_state.checkpoint_head
 THEN RAISE EXCEPTION 'I_Mortal reservation checkpoint outcome uncertain';END IF;
 IF result_status='denied' AND after_state.attempt_count=before_state.attempt_count THEN
  RETURN QUERY SELECT result_status,before_state.checkpoint_sequence,before_state.checkpoint_head,before_state.writer_generation;RETURN;
 END IF;
 IF result_status<>'reserved' OR after_state.attempt_count<>before_state.attempt_count+1
 THEN RAISE EXCEPTION 'I_Mortal reservation checkpoint outcome uncertain';END IF;
 next_sequence:=before_state.checkpoint_sequence+1;
 -- Public fixed-width checksum only; no signature, ZK proof or attestation.
 next_head:=sha256(convert_to('I_Mortal:ENROLLMENT-RESERVATION-CHECKPOINT:V1'||chr(10),'UTF8')||
  before_state.checkpoint_head||int8send(next_sequence)||int8send(p_writer)||
  p_namespace||p_account||p_scope||p_attempt||p_runtime||p_policy);
 IF next_head IS NULL OR next_head=zero_hash THEN RAISE EXCEPTION 'I_Mortal reservation checkpoint outcome uncertain';END IF;
 UPDATE I_Mortal_enrollment_reservation_v1.partitions a
 SET checkpoint_sequence=next_sequence,checkpoint_head=next_head
 WHERE a.authority_namespace=p_namespace AND a.account_digest=p_account;
 RETURN QUERY SELECT result_status,next_sequence,next_head,p_writer;
END $$;
REVOKE ALL ON FUNCTION I_Mortal_enrollment_reservation_v1.reserve_fenced(bytea,bytea,bytea,bytea,bytea,bytea,bigint,bigint,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION I_Mortal_enrollment_reservation_v1.reserve(bytea,bytea,bytea,bytea,bytea,bytea,bigint) FROM PUBLIC;
-- No runtime grants. Enrolled native role MUST NOT execute the unfenced helper.
-- Independently burned command ownership, verified SQL commit/readback and
-- authenticated checkpoint CAS remain required BEFORE context exposure.
COMMIT;
