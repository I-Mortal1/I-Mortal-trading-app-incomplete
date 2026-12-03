-- I_Mortal UNSELECTED exact stored event readback; no grants.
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
END $$;
CREATE FUNCTION I_Mortal_clock_requests_v1.read_pending(p_namespace bytea,p_server bytea,p_nonce bytea,p_reservation bytea,p_request bytea,p_context bytea,p_writer bigint,p_phase integer,p_event bytea)
RETURNS TABLE(authority_namespace bytea,server_key_digest bytea,nonce_digest bytea,reservation_digest bytea,request_digest bytea,context_digest bytea,writer_generation bigint,request_phase integer,sql_head bytea,partition_id integer,stream_digest bytea,before_sequence bigint,before_head bytea,after_sequence bigint,after_head bytea,event_digest bytea,confirmed boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_writer IS NULL OR p_writer<=0 OR p_phase IS NULL OR p_phase NOT IN (0,1) THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_server,p_nonce,p_reservation,p_request,p_context,p_event] LOOP
 IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 PERFORM pg_advisory_xact_lock(('x'||substr(encode(sha256(convert_to('I_Mortal:CLOCK-REQUEST-FENCE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce),'hex'),1,16))::bit(64)::bigint);
 IF EXISTS(SELECT 1 FROM I_Mortal_clock_requests_v1.retired_requests q WHERE q.authority_namespace=p_namespace AND q.server_key_digest=p_server AND q.nonce_digest=p_nonce) THEN RETURN;END IF;
 RETURN QUERY SELECT r.authority_namespace,r.server_key_digest,r.nonce_digest,r.reservation_digest,r.request_digest,r.context_digest,r.writer_generation,e.request_phase,e.sql_head,e.partition_id,p.stream_digest,e.before_sequence,e.before_head,e.after_sequence,e.after_head,e.event_digest,e.confirmed
 FROM I_Mortal_clock_requests_v1.requests r
 JOIN I_Mortal_clock_requests_v1.checkpoint_events e ON e.authority_namespace=r.authority_namespace
 AND e.server_key_digest=r.server_key_digest AND e.nonce_digest=r.nonce_digest
 JOIN I_Mortal_clock_requests_v1.checkpoint_partitions p ON p.authority_namespace=e.authority_namespace AND p.partition_id=e.partition_id
 WHERE r.authority_namespace=p_namespace AND r.server_key_digest=p_server AND r.nonce_digest=p_nonce AND r.reservation_digest=p_reservation AND r.request_digest=p_request AND r.context_digest=p_context AND r.writer_generation=p_writer AND e.event_digest=p_event AND e.request_phase=p_phase AND r.phase=p_phase AND e.sql_head=r.evidence_head
 AND p.writer_generation=r.writer_generation AND NOT e.confirmed AND p.pending_event=e.event_digest AND p.sequence=e.before_sequence AND p.evidence_head=e.before_head;
END $$;
REVOKE ALL ON FUNCTION I_Mortal_clock_requests_v1.read_pending(bytea,bytea,bytea,bytea,bytea,bytea,bigint,integer,bytea) FROM PUBLIC;
CREATE FUNCTION I_Mortal_clock_requests_v1.read_confirmed(p_namespace bytea,p_server bytea,p_nonce bytea,p_reservation bytea,p_request bytea,p_context bytea,p_writer bigint,p_phase integer,p_event bytea)
RETURNS TABLE(authority_namespace bytea,server_key_digest bytea,nonce_digest bytea,reservation_digest bytea,request_digest bytea,context_digest bytea,writer_generation bigint,request_phase integer,sql_head bytea,partition_id integer,stream_digest bytea,before_sequence bigint,before_head bytea,after_sequence bigint,after_head bytea,event_digest bytea,confirmed boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET lock_timeout='1s' AS $$
DECLARE item bytea;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR p_writer IS NULL OR p_writer<=0 OR p_phase IS NULL OR p_phase NOT IN (0,1) THEN RETURN;END IF;
 FOREACH item IN ARRAY ARRAY[p_namespace,p_server,p_nonce,p_reservation,p_request,p_context,p_event] LOOP
 IF item IS NULL OR octet_length(item)<>32 OR item=decode(repeat('00',32),'hex') THEN RETURN;END IF;
 END LOOP;
 PERFORM pg_advisory_xact_lock(('x'||substr(encode(sha256(convert_to('I_Mortal:CLOCK-REQUEST-FENCE:V1'||chr(10),'UTF8')||p_namespace||p_server||p_nonce),'hex'),1,16))::bit(64)::bigint);
 IF EXISTS(SELECT 1 FROM I_Mortal_clock_requests_v1.retired_requests q WHERE q.authority_namespace=p_namespace AND q.server_key_digest=p_server AND q.nonce_digest=p_nonce) THEN RETURN;END IF;
 RETURN QUERY SELECT r.authority_namespace,r.server_key_digest,r.nonce_digest,r.reservation_digest,r.request_digest,r.context_digest,r.writer_generation,e.request_phase,e.sql_head,e.partition_id,p.stream_digest,e.before_sequence,e.before_head,e.after_sequence,e.after_head,e.event_digest,e.confirmed
 FROM I_Mortal_clock_requests_v1.requests r
 JOIN I_Mortal_clock_requests_v1.checkpoint_events e ON e.authority_namespace=r.authority_namespace
 AND e.server_key_digest=r.server_key_digest AND e.nonce_digest=r.nonce_digest
 JOIN I_Mortal_clock_requests_v1.checkpoint_partitions p ON p.authority_namespace=e.authority_namespace AND p.partition_id=e.partition_id
 WHERE r.authority_namespace=p_namespace AND r.server_key_digest=p_server AND r.nonce_digest=p_nonce AND r.reservation_digest=p_reservation AND r.request_digest=p_request AND r.context_digest=p_context AND r.writer_generation=p_writer AND e.event_digest=p_event AND e.request_phase=p_phase AND r.phase=p_phase AND e.sql_head=r.evidence_head
 AND p.writer_generation=r.writer_generation AND e.confirmed AND p.pending_event IS NULL AND p.sequence=e.after_sequence AND p.evidence_head=e.after_head;
END $$;
REVOKE ALL ON FUNCTION I_Mortal_clock_requests_v1.read_confirmed(bytea,bytea,bytea,bytea,bytea,bytea,bigint,integer,bytea) FROM PUBLIC;
COMMIT;
