-- I_Mortal UNSELECTED atomic request/pending-witness candidate; no grants.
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
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='i_mortal_clock_requests_v1' AND nspowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) THEN
 RAISE EXCEPTION 'I_Mortal exact owned clock schema required';END IF;
 IF EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace n ON n.oid=f.pronamespace
 CROSS JOIN LATERAL aclexplode(COALESCE(f.proacl,acldefault('f',f.proowner))) a
 WHERE n.nspname='i_mortal_clock_requests_v1' AND a.grantee<>f.proowner AND a.privilege_type='EXECUTE') THEN
 RAISE EXCEPTION 'I_Mortal legacy clock function grants must be retired';END IF;
END $$;
CREATE TABLE I_Mortal_clock_requests_v1.checkpoint_partitions (
 authority_namespace bytea NOT NULL CHECK(octet_length(authority_namespace)=32 AND authority_namespace<>decode(repeat('00',32),'hex')),
 partition_id integer NOT NULL CHECK(partition_id BETWEEN 0 AND 255),
 stream_digest bytea NOT NULL CHECK(octet_length(stream_digest)=32),
 writer_generation bigint NOT NULL CHECK(writer_generation>0),
 sequence bigint NOT NULL CHECK(sequence BETWEEN 0 AND 9223372036854775807),
 evidence_head bytea NOT NULL CHECK(octet_length(evidence_head)=32 AND evidence_head<>decode(repeat('00',32),'hex')),
 pending_event bytea CHECK(octet_length(pending_event)=32),
 PRIMARY KEY(authority_namespace,partition_id),UNIQUE(authority_namespace,stream_digest)
);
CREATE TABLE I_Mortal_clock_requests_v1.checkpoint_events (
 authority_namespace bytea NOT NULL,partition_id integer NOT NULL,
 event_digest bytea NOT NULL CHECK(octet_length(event_digest)=32 AND event_digest<>decode(repeat('00',32),'hex')),
 server_key_digest bytea NOT NULL,nonce_digest bytea NOT NULL,
 before_sequence bigint NOT NULL CHECK(before_sequence BETWEEN 0 AND 9223372036854775806),
 before_head bytea NOT NULL CHECK(octet_length(before_head)=32),
 after_sequence bigint NOT NULL CHECK(after_sequence=before_sequence+1),
 after_head bytea NOT NULL CHECK(octet_length(after_head)=32),
 request_phase integer NOT NULL CHECK(request_phase IN(0,1)),
 sql_head bytea NOT NULL CHECK(octet_length(sql_head)=32),
 confirmed boolean NOT NULL DEFAULT false,
 PRIMARY KEY(authority_namespace,event_digest),
 UNIQUE(authority_namespace,partition_id,after_sequence),
 UNIQUE(authority_namespace,server_key_digest,nonce_digest,request_phase),
 FOREIGN KEY(authority_namespace,partition_id) REFERENCES I_Mortal_clock_requests_v1.checkpoint_partitions,
 FOREIGN KEY(authority_namespace,server_key_digest,nonce_digest) REFERENCES I_Mortal_clock_requests_v1.requests
);
-- Operator-only bootstrap data consistency, never proof of enrolled witness.
CREATE FUNCTION I_Mortal_clock_requests_v1.initialize_partition(p_namespace bytea,p_partition integer,p_writer bigint)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE scope bytea;
BEGIN
 IF p_namespace IS NULL OR octet_length(p_namespace)<>32 OR p_namespace=decode(repeat('00',32),'hex')
 OR p_partition IS NULL OR p_partition NOT BETWEEN 0 AND 255 OR p_writer IS NULL OR p_writer<=0 THEN
 RAISE EXCEPTION 'I_Mortal clock partition initialization denied';END IF;
 scope:=p_namespace||decode(lpad(to_hex(p_partition),2,'0'),'hex');
 INSERT INTO I_Mortal_clock_requests_v1.checkpoint_partitions VALUES(p_namespace,p_partition,
 sha256(convert_to('I_Mortal:CLOCK-CHECKPOINT-STREAM:V1'||chr(10),'UTF8')||scope),p_writer,0,
 sha256(convert_to('I_Mortal:CLOCK-CHECKPOINT-GENESIS:V1'||chr(10),'UTF8')||scope),NULL);
END $$;
CREATE FUNCTION I_Mortal_clock_requests_v1.apply_pending(
 p_namespace bytea,p_server bytea,p_nonce bytea,p_reservation bytea,p_request bytea,p_context bytea,p_writer bigint,
 p_phase integer,p_expected_sequence bigint,p_expected_head bytea)
RETURNS TABLE(partition_id integer,stream_digest bytea,before_sequence bigint,before_head bytea,
 after_sequence bigint,after_head bytea,event_digest bytea,request_phase integer,sql_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE part integer;item bytea;state I_Mortal_clock_requests_v1.checkpoint_partitions%ROWTYPE;
 effect record;event bytea;next_head bytea;reserve_head bytea;binding bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_writer IS NULL OR p_writer<=0
 OR p_phase IS NULL OR p_phase NOT IN(0,1) OR p_expected_sequence IS NULL
 OR p_expected_sequence NOT BETWEEN 0 AND 9223372036854775806 THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_server,p_nonce,p_reservation,p_request,p_context,p_expected_head] LOOP
 IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 part:=get_byte(sha256(convert_to('I_Mortal:CLOCK-CHECKPOINT-PARTITION:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce),0);
 SELECT r.* INTO state FROM I_Mortal_clock_requests_v1.checkpoint_partitions r
 WHERE r.authority_namespace=p_namespace AND r.partition_id=part FOR UPDATE;
 IF NOT FOUND OR state.writer_generation<>p_writer OR state.sequence<>p_expected_sequence
 OR state.evidence_head<>p_expected_head OR state.pending_event IS NOT NULL THEN RETURN;END IF;
 binding:=p_namespace||p_server||p_nonce||p_reservation||p_request||p_context||int8send(p_writer);
 reserve_head:=sha256(convert_to('I_Mortal:CLOCK-REQUEST-RESERVE:V1'||chr(10),'UTF8')||binding);
 IF p_phase=0 THEN
 SELECT * INTO effect FROM I_Mortal_clock_requests_v1.reserve(p_namespace,p_server,p_nonce,p_reservation,p_request,p_context,p_writer);
 ELSE
 IF NOT EXISTS(SELECT 1 FROM I_Mortal_clock_requests_v1.checkpoint_events e WHERE e.authority_namespace=p_namespace
 AND e.server_key_digest=p_server AND e.nonce_digest=p_nonce AND e.request_phase=0 AND e.confirmed AND e.sql_head=reserve_head) THEN RETURN;END IF;
 SELECT * INTO effect FROM I_Mortal_clock_requests_v1.consume(p_namespace,p_server,p_nonce,p_reservation,p_request,p_context,p_writer,reserve_head);
 END IF;
 IF NOT FOUND THEN RETURN;END IF;
 event:=sha256(convert_to('I_Mortal:CLOCK-CHECKPOINT-EVENT:V1'||chr(10),'UTF8')||binding||decode(lpad(to_hex(p_phase),2,'0'),'hex')||effect.evidence_head);
 next_head:=sha256(convert_to('I_Mortal:CLOCK-CHECKPOINT-ADVANCE:V1'||chr(10),'UTF8')||state.stream_digest||int8send(state.sequence)||state.evidence_head||event);
 -- A conflict raises, rolling back the request effect too. Never return after
 -- an orphan effect without its pending record.
 INSERT INTO I_Mortal_clock_requests_v1.checkpoint_events VALUES(p_namespace,part,event,p_server,p_nonce,
 state.sequence,state.evidence_head,state.sequence+1,next_head,p_phase,effect.evidence_head,false);
 UPDATE I_Mortal_clock_requests_v1.checkpoint_partitions r SET pending_event=event
 WHERE r.authority_namespace=p_namespace AND r.partition_id=part;
 RETURN QUERY SELECT part,state.stream_digest,state.sequence,state.evidence_head,state.sequence+1,next_head,event,p_phase,effect.evidence_head;
END $$;
-- Only independently admitted witness-confirmation factory may call this port.
-- Supplied public head/sequence are consistency inputs, NOT witness proof.
CREATE FUNCTION I_Mortal_clock_requests_v1.confirm_pending(p_namespace bytea,p_partition integer,p_event bytea,p_sequence bigint,p_head bytea)
RETURNS TABLE(sequence bigint,evidence_head bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE state I_Mortal_clock_requests_v1.checkpoint_partitions%ROWTYPE;entry I_Mortal_clock_requests_v1.checkpoint_events%ROWTYPE;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_namespace IS NULL OR octet_length(p_namespace)<>32
 OR p_event IS NULL OR octet_length(p_event)<>32 OR p_head IS NULL OR octet_length(p_head)<>32
 OR p_partition IS NULL OR p_partition NOT BETWEEN 0 AND 255 OR p_sequence IS NULL OR p_sequence<=0 THEN RETURN;END IF;
 SELECT r.* INTO state FROM I_Mortal_clock_requests_v1.checkpoint_partitions r
 WHERE r.authority_namespace=p_namespace AND r.partition_id=p_partition FOR UPDATE;
 IF NOT FOUND THEN RETURN;END IF;
 SELECT e.* INTO entry FROM I_Mortal_clock_requests_v1.checkpoint_events e
 WHERE e.authority_namespace=p_namespace AND e.event_digest=p_event AND e.partition_id=p_partition;
 IF NOT FOUND OR entry.after_sequence<>p_sequence OR entry.after_head<>p_head THEN RETURN;END IF;
 IF entry.confirmed THEN
 IF state.pending_event IS NULL AND state.sequence=p_sequence AND state.evidence_head=p_head THEN
 RETURN QUERY SELECT state.sequence,state.evidence_head;END IF;
 RETURN;
 END IF;
 IF state.pending_event IS DISTINCT FROM p_event OR state.sequence<>entry.before_sequence OR state.evidence_head<>entry.before_head THEN RETURN;END IF;
 UPDATE I_Mortal_clock_requests_v1.checkpoint_events e SET confirmed=true WHERE e.authority_namespace=p_namespace AND e.event_digest=p_event;
 UPDATE I_Mortal_clock_requests_v1.checkpoint_partitions r SET sequence=p_sequence,evidence_head=p_head,pending_event=NULL
 WHERE r.authority_namespace=p_namespace AND r.partition_id=p_partition;
 RETURN QUERY SELECT p_sequence,p_head;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA I_Mortal_clock_requests_v1 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA I_Mortal_clock_requests_v1 FROM PUBLIC;
COMMIT;
