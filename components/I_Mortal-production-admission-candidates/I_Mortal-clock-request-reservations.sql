-- I_Mortal UNSELECTED per-clock-request tombstones; no login/runtime grants.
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
CREATE SCHEMA I_Mortal_clock_requests_v1;
REVOKE ALL ON SCHEMA I_Mortal_clock_requests_v1 FROM PUBLIC;
CREATE TABLE I_Mortal_clock_requests_v1.requests (
 authority_namespace bytea NOT NULL CHECK(octet_length(authority_namespace)=32 AND authority_namespace<>decode(repeat('00',32),'hex')),
 server_key_digest bytea NOT NULL CHECK(octet_length(server_key_digest)=32 AND server_key_digest<>decode(repeat('00',32),'hex')),
 nonce_digest bytea NOT NULL CHECK(octet_length(nonce_digest)=32 AND nonce_digest<>decode(repeat('00',32),'hex')),
 reservation_digest bytea NOT NULL CHECK(octet_length(reservation_digest)=32 AND reservation_digest<>decode(repeat('00',32),'hex')),
 request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32 AND request_digest<>decode(repeat('00',32),'hex')),
 context_digest bytea NOT NULL CHECK(octet_length(context_digest)=32 AND context_digest<>decode(repeat('00',32),'hex')),
 writer_generation bigint NOT NULL CHECK(writer_generation>0),
 phase integer NOT NULL CHECK(phase IN (0,1)),
 evidence_head bytea NOT NULL CHECK(octet_length(evidence_head)=32 AND evidence_head<>decode(repeat('00',32),'hex')),
 PRIMARY KEY(authority_namespace,server_key_digest,nonce_digest),
 UNIQUE(authority_namespace,reservation_digest)
);
-- I_Mortal sticky per-nonce retirement: no runtime mutation/reset API.
CREATE TABLE I_Mortal_clock_requests_v1.retired_requests (
 authority_namespace bytea NOT NULL CHECK(octet_length(authority_namespace)=32 AND authority_namespace<>decode(repeat('00',32),'hex')),
 server_key_digest bytea NOT NULL CHECK(octet_length(server_key_digest)=32 AND server_key_digest<>decode(repeat('00',32),'hex')),
 nonce_digest bytea NOT NULL CHECK(octet_length(nonce_digest)=32 AND nonce_digest<>decode(repeat('00',32),'hex')),
 reservation_digest bytea NOT NULL CHECK(octet_length(reservation_digest)=32 AND reservation_digest<>decode(repeat('00',32),'hex')),
 request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32 AND request_digest<>decode(repeat('00',32),'hex')),
 context_digest bytea NOT NULL CHECK(octet_length(context_digest)=32 AND context_digest<>decode(repeat('00',32),'hex')),
 writer_generation bigint NOT NULL CHECK(writer_generation>0),
 reason_code integer NOT NULL CHECK(reason_code BETWEEN 0 AND 3),
 retirement_head bytea NOT NULL CHECK(octet_length(retirement_head)=32 AND retirement_head<>decode(repeat('00',32),'hex')),
 PRIMARY KEY(authority_namespace,server_key_digest,nonce_digest)
);
CREATE FUNCTION I_Mortal_clock_requests_v1.reserve(p_namespace bytea,p_server bytea,p_nonce bytea,p_reservation bytea,p_request bytea,p_context bytea,p_writer bigint)
RETURNS TABLE(phase integer,evidence_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;initial bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_writer IS NULL OR p_writer<=0 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_server,p_nonce,p_reservation,p_request,p_context] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 PERFORM pg_advisory_xact_lock(('x'||substr(encode(sha256(convert_to('I_Mortal:CLOCK-REQUEST-FENCE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce),'hex'),1,16))::bit(64)::bigint);
 IF EXISTS(SELECT 1 FROM I_Mortal_clock_requests_v1.retired_requests q WHERE q.authority_namespace=p_namespace AND q.server_key_digest=p_server AND q.nonce_digest=p_nonce) THEN RETURN;END IF;
 initial:=sha256(convert_to('I_Mortal:CLOCK-REQUEST-RESERVE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce||p_reservation||p_request||p_context||int8send(p_writer));
 INSERT INTO I_Mortal_clock_requests_v1.requests VALUES(p_namespace,p_server,p_nonce,p_reservation,p_request,p_context,p_writer,0,initial) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN;END IF;
 RETURN QUERY SELECT 0,initial;
END $$;
CREATE FUNCTION I_Mortal_clock_requests_v1.consume(p_namespace bytea,p_server bytea,p_nonce bytea,p_reservation bytea,p_request bytea,p_context bytea,p_writer bigint,p_expected_head bytea)
RETURNS TABLE(phase integer,evidence_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;before_state I_Mortal_clock_requests_v1.requests%ROWTYPE;next_head bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_writer IS NULL OR p_writer<=0 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_server,p_nonce,p_reservation,p_request,p_context] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 IF p_expected_head IS NULL OR octet_length(p_expected_head)<>32
 OR p_expected_head=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 PERFORM pg_advisory_xact_lock(('x'||substr(encode(sha256(convert_to('I_Mortal:CLOCK-REQUEST-FENCE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce),'hex'),1,16))::bit(64)::bigint);
 IF EXISTS(SELECT 1 FROM I_Mortal_clock_requests_v1.retired_requests q WHERE q.authority_namespace=p_namespace AND q.server_key_digest=p_server AND q.nonce_digest=p_nonce) THEN RETURN;END IF;
 SELECT r.* INTO before_state FROM I_Mortal_clock_requests_v1.requests r
 WHERE r.authority_namespace=p_namespace AND r.server_key_digest=p_server AND r.nonce_digest=p_nonce AND r.reservation_digest=p_reservation AND r.request_digest=p_request AND r.context_digest=p_context AND r.writer_generation=p_writer FOR UPDATE;
 IF NOT FOUND OR before_state.phase<>0 OR before_state.evidence_head<>p_expected_head THEN RETURN;END IF;
 next_head:=sha256(convert_to('I_Mortal:CLOCK-REQUEST-CONSUME:V1'||chr(10),'UTF8')||p_expected_head||p_namespace||p_server||p_nonce||p_reservation||p_request||p_context||int8send(p_writer));
 UPDATE I_Mortal_clock_requests_v1.requests r SET phase=1,evidence_head=next_head
 WHERE r.authority_namespace=p_namespace AND r.server_key_digest=p_server AND r.nonce_digest=p_nonce AND r.reservation_digest=p_reservation AND r.request_digest=p_request AND r.context_digest=p_context AND r.writer_generation=p_writer AND r.phase=0;
 IF NOT FOUND THEN RETURN;END IF;
 RETURN QUERY SELECT 1,next_head;
END $$;
CREATE FUNCTION I_Mortal_clock_requests_v1.read_state(p_namespace bytea,p_server bytea,p_nonce bytea,p_reservation bytea,p_request bytea,p_context bytea,p_writer bigint)
RETURNS TABLE(authority_namespace bytea,server_key_digest bytea,nonce_digest bytea,reservation_digest bytea,request_digest bytea,context_digest bytea,writer_generation bigint,phase integer,evidence_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_writer IS NULL OR p_writer<=0 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_server,p_nonce,p_reservation,p_request,p_context] LOOP
  IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 PERFORM pg_advisory_xact_lock(('x'||substr(encode(sha256(convert_to('I_Mortal:CLOCK-REQUEST-FENCE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce),'hex'),1,16))::bit(64)::bigint);
 IF EXISTS(SELECT 1 FROM I_Mortal_clock_requests_v1.retired_requests q WHERE q.authority_namespace=p_namespace AND q.server_key_digest=p_server AND q.nonce_digest=p_nonce) THEN RETURN;END IF;
 RETURN QUERY SELECT r.authority_namespace,r.server_key_digest,r.nonce_digest,r.reservation_digest,r.request_digest,r.context_digest,r.writer_generation,r.phase,r.evidence_head
 FROM I_Mortal_clock_requests_v1.requests r WHERE r.authority_namespace=p_namespace AND r.server_key_digest=p_server AND r.nonce_digest=p_nonce AND r.reservation_digest=p_reservation AND r.request_digest=p_request AND r.context_digest=p_context AND r.writer_generation=p_writer;
END $$;
-- Independently admitted retirement actor only; no grants are created here.
CREATE FUNCTION I_Mortal_clock_requests_v1.retire_request(p_namespace bytea,p_server bytea,p_nonce bytea,p_reservation bytea,p_request bytea,p_context bytea,p_writer bigint,p_reason integer)
RETURNS TABLE(retirement_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;head bytea;entry I_Mortal_clock_requests_v1.retired_requests%ROWTYPE;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_writer IS NULL OR p_writer<=0 OR p_reason IS NULL OR p_reason NOT BETWEEN 0 AND 3 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_server,p_nonce,p_reservation,p_request,p_context] LOOP
 IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 PERFORM pg_advisory_xact_lock(('x'||substr(encode(sha256(convert_to('I_Mortal:CLOCK-REQUEST-FENCE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce),'hex'),1,16))::bit(64)::bigint);
 head:=sha256(convert_to('I_Mortal:CLOCK-REQUEST-RETIRE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce||p_reservation||p_request||p_context||int8send(p_writer)||int4send(p_reason));
 INSERT INTO I_Mortal_clock_requests_v1.retired_requests VALUES(p_namespace,p_server,p_nonce,p_reservation,p_request,p_context,p_writer,p_reason,head) ON CONFLICT DO NOTHING;
 SELECT q.* INTO entry FROM I_Mortal_clock_requests_v1.retired_requests q WHERE q.authority_namespace=p_namespace AND q.server_key_digest=p_server AND q.nonce_digest=p_nonce;
 IF NOT FOUND OR entry.reservation_digest<>p_reservation OR entry.request_digest<>p_request OR entry.context_digest<>p_context OR entry.writer_generation<>p_writer OR entry.reason_code<>p_reason OR entry.retirement_head<>head THEN RETURN;END IF;
 RETURN QUERY SELECT head;
END $$;
CREATE FUNCTION I_Mortal_clock_requests_v1.read_retired(p_namespace bytea,p_server bytea,p_nonce bytea,p_reservation bytea,p_request bytea,p_context bytea,p_writer bigint,p_reason integer)
RETURNS TABLE(authority_namespace bytea,server_key_digest bytea,nonce_digest bytea,reservation_digest bytea,request_digest bytea,context_digest bytea,writer_generation bigint,reason_code integer,retirement_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_writer IS NULL OR p_writer<=0 OR p_reason IS NULL OR p_reason NOT BETWEEN 0 AND 3 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_server,p_nonce,p_reservation,p_request,p_context] LOOP
 IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 PERFORM pg_advisory_xact_lock(('x'||substr(encode(sha256(convert_to('I_Mortal:CLOCK-REQUEST-FENCE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce),'hex'),1,16))::bit(64)::bigint);
 RETURN QUERY SELECT q.authority_namespace,q.server_key_digest,q.nonce_digest,q.reservation_digest,q.request_digest,q.context_digest,q.writer_generation,q.reason_code,q.retirement_head
 FROM I_Mortal_clock_requests_v1.retired_requests q
 WHERE q.authority_namespace=p_namespace AND q.server_key_digest=p_server AND q.nonce_digest=p_nonce AND q.reservation_digest=p_reservation AND q.request_digest=p_request AND q.context_digest=p_context AND q.writer_generation=p_writer AND q.reason_code=p_reason;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA I_Mortal_clock_requests_v1 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA I_Mortal_clock_requests_v1 FROM PUBLIC;
COMMIT;
