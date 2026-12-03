-- I_Mortal UNSELECTED irreversible retirement progress ledger; no runtime grants.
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
CREATE SCHEMA I_Mortal_enrollment_retirement_v1;
REVOKE ALL ON SCHEMA I_Mortal_enrollment_retirement_v1 FROM PUBLIC;
CREATE TABLE I_Mortal_enrollment_retirement_v1.attempts (
 authority_namespace bytea NOT NULL CHECK(octet_length(authority_namespace)=32 AND authority_namespace<>decode(repeat('00',32),'hex')),
 account_digest bytea NOT NULL CHECK(octet_length(account_digest)=32 AND account_digest<>decode(repeat('00',32),'hex')),
 attempt_digest bytea NOT NULL CHECK(octet_length(attempt_digest)=32 AND attempt_digest<>decode(repeat('00',32),'hex')),
 request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32 AND request_digest<>decode(repeat('00',32),'hex')),
 phase integer NOT NULL CHECK(phase BETWEEN 0 AND 6),
 evidence_head bytea NOT NULL CHECK(octet_length(evidence_head)=32 AND evidence_head<>decode(repeat('00',32),'hex')),
 PRIMARY KEY(authority_namespace,account_digest),
 UNIQUE(authority_namespace,attempt_digest)
);
CREATE TABLE I_Mortal_enrollment_retirement_v1.history (
 authority_namespace bytea NOT NULL, account_digest bytea NOT NULL,
 phase integer NOT NULL CHECK(phase BETWEEN 1 AND 6),
 previous_head bytea NOT NULL CHECK(octet_length(previous_head)=32),
 receipt_digest bytea NOT NULL CHECK(octet_length(receipt_digest)=32 AND receipt_digest<>decode(repeat('00',32),'hex')),
 evidence_head bytea NOT NULL CHECK(octet_length(evidence_head)=32),
 PRIMARY KEY(authority_namespace,account_digest,phase),
 UNIQUE(authority_namespace,receipt_digest),
 FOREIGN KEY(authority_namespace,account_digest) REFERENCES I_Mortal_enrollment_retirement_v1.attempts
);
CREATE FUNCTION I_Mortal_enrollment_retirement_v1.claim(
 p_namespace bytea,p_account bytea,p_attempt bytea,p_request bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;initial bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RETURN 'denied';END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_account,p_attempt,p_request] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN 'denied';END IF;
 END LOOP;
 initial:=sha256(convert_to('I_Mortal:RETIREMENT-CLAIM:V1'||chr(10),'UTF8')||p_namespace||p_account||p_attempt||p_request);
 INSERT INTO I_Mortal_enrollment_retirement_v1.attempts VALUES(p_namespace,p_account,p_attempt,p_request,0,initial) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN 'denied';END IF;
 RETURN 'claimed';
END $$;
CREATE FUNCTION I_Mortal_enrollment_retirement_v1.advance(
 p_namespace bytea,p_account bytea,p_attempt bytea,p_request bytea,
 p_expected_phase integer,p_expected_head bytea,p_receipt bytea)
RETURNS TABLE(phase integer,evidence_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE before_state I_Mortal_enrollment_retirement_v1.attempts%ROWTYPE;item bytea;next_head bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_expected_phase IS NULL OR p_expected_phase NOT BETWEEN 0 AND 5 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_account,p_attempt,p_request,p_expected_head,p_receipt] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 SELECT a.* INTO before_state FROM I_Mortal_enrollment_retirement_v1.attempts a
 WHERE a.authority_namespace=p_namespace AND a.account_digest=p_account FOR UPDATE;
 IF NOT FOUND OR before_state.attempt_digest<>p_attempt OR before_state.request_digest<>p_request
  OR before_state.phase<>p_expected_phase OR before_state.evidence_head<>p_expected_head THEN RETURN;END IF;
 next_head:=sha256(convert_to('I_Mortal:RETIREMENT-PHASE:V1'||chr(10),'UTF8')||p_expected_head||int4send(p_expected_phase+1)||p_namespace||p_account||p_attempt||p_request||p_receipt);
 INSERT INTO I_Mortal_enrollment_retirement_v1.history VALUES(p_namespace,p_account,p_expected_phase+1,p_expected_head,p_receipt,next_head) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN;END IF;
 UPDATE I_Mortal_enrollment_retirement_v1.attempts a SET phase=p_expected_phase+1,evidence_head=next_head
 WHERE a.authority_namespace=p_namespace AND a.account_digest=p_account;
 RETURN QUERY SELECT p_expected_phase+1,next_head;
END $$;
CREATE FUNCTION I_Mortal_enrollment_retirement_v1.read_phase(
 p_namespace bytea,p_account bytea,p_attempt bytea,p_request bytea,p_phase integer,p_head bytea)
RETURNS TABLE(authority_namespace bytea,account_digest bytea,attempt_digest bytea,
 request_digest bytea,phase integer,previous_head bytea,receipt_digest bytea,evidence_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_phase IS NULL OR p_phase NOT BETWEEN 1 AND 6 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_account,p_attempt,p_request,p_head] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 RETURN QUERY SELECT a.authority_namespace,a.account_digest,a.attempt_digest,a.request_digest,
  h.phase,h.previous_head,h.receipt_digest,h.evidence_head
 FROM I_Mortal_enrollment_retirement_v1.attempts a JOIN I_Mortal_enrollment_retirement_v1.history h
 ON a.authority_namespace=h.authority_namespace AND a.account_digest=h.account_digest
 WHERE a.authority_namespace=p_namespace AND a.account_digest=p_account
  AND a.attempt_digest=p_attempt AND a.request_digest=p_request AND a.phase=p_phase
  AND a.evidence_head=p_head AND h.phase=a.phase AND h.evidence_head=a.evidence_head;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA I_Mortal_enrollment_retirement_v1 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA I_Mortal_enrollment_retirement_v1 FROM PUBLIC;
-- No runtime/agent grants; no clear/reset/recovery or signing authority.
COMMIT;
