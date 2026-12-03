"""Synthetic local server/client flow; real TLS/signatures, MOCKED SNP/anchors."""
from contextlib import contextmanager
from copy import deepcopy
from unittest.mock import patch
import socket,ssl,struct,threading,time,unittest
import test_mailbox_tls as tls_fixture
import test_titan_composition as root_fixture
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody.google_snp_channel import GoogleSnpChannelVerifier,google_snp_signed_client_channel
from imortal_custody.mailbox_tls import AttestedMailboxTlsClient
from imortal_custody.mailbox_receiver import ProtectedMailboxInputReceiver
from imortal_custody.mailbox_listener import ProtectedMailboxListenerRequest,mailbox_input_server
from imortal_custody.titan_authority import ProtectedTitanRootAuthorization
from imortal_custody.titan_inputs import ProtectedTitanMailboxInputs
from imortal_custody.mailbox_plans import ProtectedMailboxOperatorPlans
from imortal_custody.mailbox_factory import ProtectedMailboxRequestFactory
from imortal_custody.journal import AuthorizationJournal
import test_titan_enrollment as anchor_fixture
from pathlib import Path

class Tests(unittest.TestCase):
    finish=tls_fixture.Tests.finish
    @classmethod
    def setUpClass(cls):tls_fixture.Tests.setUpClass.__func__(cls);root_fixture.Tests.setUpClass()
    def setUp(self):
        tls_fixture.Tests.setUp(self);self.results={};self.calls=[];self.done=threading.Event()
        self.inputs=ProtectedTitanMailboxInputs(clock=lambda:self.now);self.addCleanup(self.inputs.close)
    def start(self,mode='complete',maximum=4):
        outer=self
        @contextmanager
        def factory(*,connection,peer_certificate_sha256,binding):
            self.calls.append(peer_certificate_sha256)
            if mode=='fake-request':yield object();return
            case=root_fixture.Tests('test_enroll_send_and_global_quota');case.bootstrap=self.root;case.ak=self.ak;case.channel_key=self.channel;case.setUp()
            if mode=='mutable-collector':
                original=case.collector.collect.side_effect;shared={}
                def reused(**kwargs):
                    shared.clear();shared.update(deepcopy(original(**kwargs)));return shared
                case.collector.collect.side_effect=reused
            try:
                class Peers:
                    def is_current(_,fingerprint,subject,now):return mode!='foreign-peer' and fingerprint==peer_certificate_sha256 and subject==case.operator_subject
                args=case.prepare('enroll',intent_ref='a'*64)
                if mode in ('preauthorized-plan','protected-factory'):
                    plans=AuthorizationJournal(Path(case.tmp.name)/'operator-plans',stream='9'*64,anchor=anchor_fixture.Anchor(),bootstrap=True)
                    case.addCleanup(plans.close)
                    store=ProtectedMailboxOperatorPlans(journal=plans,root_journal=case.journal,actors=case.actors,
                        root_policy=case.gate.policy,origin=self.client.origin,workload_digest=case.verifier.image,
                        release_digest='7'*64,channel_spki_digest=case.verifier.channel,peer_authority=Peers(),clock=lambda:case.now)
                    store.publish(authority=args['authority'],plan=args['plan'],challenge=args['challenge'],
                        root_receipt=args['root_receipt'],peer_certificate_sha256=peer_certificate_sha256)
                    if mode=='protected-factory':
                        adapter=GoogleSnpChannelVerifier(verifier=case.verifier,release_authority=self.authority,
                            origin=self.client.origin,release_digest='7'*64)
                        protected=ProtectedMailboxRequestFactory(context=self.server_context,plans=store,
                            authority=case.make_gate(),admission=case.mail_admission,inputs=self.inputs,channel_adapter=adapter,
                            route=case.args['route'],quota_journal=case.quota_journal,private_egress=case.args['private_egress'],
                            clock=case.args['clock'],daily_application_budget=1,max_parallel_sends=1)
                        try:
                            with protected(connection=connection,peer_certificate_sha256=peer_certificate_sha256,binding=binding) as request:
                                yield request
                                self.results['completion']=request._result
                        finally:protected.close()
                        self.results['plan_state']=plans.current(args['challenge']['request_id'])['state']
                        return
                    auth=store.claim(connection=connection,binding=binding,authority=case.make_gate(),admission=case.mail_admission)
                    self.results['plan_state']=plans.current(args['challenge']['request_id'])['state']
                else:auth=ProtectedTitanRootAuthorization(**args)
                with ProtectedMailboxInputReceiver(context=self.server_context,authority=auth,inputs=self.inputs,
                    peer_authority=Peers(),origin=self.client.origin,release_digest='7'*64) as receiver:
                    adapter=GoogleSnpChannelVerifier(verifier=case.verifier,release_authority=self.authority,
                        origin=self.client.origin,release_digest='7'*64)
                    with ProtectedMailboxListenerRequest(receiver=receiver,composition=case.build(authority=auth),channel_adapter=adapter) as request:
                        yield request
                        self.results['completion']=request._result
            finally:
                self.results['root_state']=case.journal.current(case.challenge['request_id'])['state']
                case.tearDown();case.doCleanups();self.done.set()
        server=mailbox_input_server(('127.0.0.1',0),context=self.server_context,request_factory=factory,max_connections=maximum)
        self.server=server
        self.client=google_snp_signed_client_channel(verifier=self.vendor,release_authority=self.authority,
            origin='https://operator.example.invalid:'+str(server.server_address[1]),release_digest='7'*64)
        client=AttestedMailboxTlsClient(context=self.context,channel=self.client,peer_ip='127.0.0.1')
        thread=threading.Thread(target=server.serve_forever,kwargs={'poll_interval':0.05},daemon=True);thread.start()
        def stop():server.shutdown();server.server_close();thread.join(2)
        self.addCleanup(stop)
        return client
    def submit(self,client):
        password=bytearray(b'synthetic-listener-input')
        try:return client.submit(intent_ref='a'*64,password=password)
        finally:self.assertFalse(any(password))
    def test_complete_listener_to_encrypted_root_admission(self):
        receipt=self.submit(self.start());self.assertTrue(self.done.wait(10))
        self.assertEqual(receipt['protocol'],'imortal-mailbox-input-received-v1')
        self.assertIs(self.results['completion']['enrollment_admitted'],True)
        self.assertEqual(self.results['root_state'],'signed');self.assertFalse(self.inputs._entries)
        self.assertEqual(len(self.calls),1)
    def test_mutable_collector_output_is_snapshotted(self):
        receipt=self.submit(self.start('mutable-collector'));self.assertTrue(self.done.wait(10))
        self.assertEqual(receipt['protocol'],'imortal-mailbox-input-received-v1')
        self.assertIs(self.results['completion']['enrollment_admitted'],True)
    def test_preapproved_plan_resolver_to_encrypted_admission(self):
        receipt=self.submit(self.start('preauthorized-plan'));self.assertTrue(self.done.wait(10))
        self.assertEqual(receipt['protocol'],'imortal-mailbox-input-received-v1')
        self.assertIs(self.results['completion']['enrollment_admitted'],True)
        self.assertEqual(self.results['plan_state'],'operator-mail-plan-claimed')
        self.assertEqual(self.results['root_state'],'signed')
    def test_protected_factory_to_encrypted_admission(self):
        receipt=self.submit(self.start('protected-factory'));self.assertTrue(self.done.wait(10))
        self.assertEqual(receipt['protocol'],'imortal-mailbox-input-received-v1')
        self.assertIs(self.results['completion']['enrollment_admitted'],True)
        self.assertEqual(self.results['plan_state'],'operator-mail-plan-claimed')
        self.assertEqual(self.results['root_state'],'signed');self.assertFalse(self.inputs._entries)
    def test_worker_start_failure_closes_socket_and_listener_recovers(self):
        client=self.start(maximum=1)
        with patch('threading.Thread.start',side_effect=RuntimeError('synthetic thread failure')):
            with socket.create_connection(self.server.server_address,timeout=3) as conn:
                conn.settimeout(3);self.assertEqual(conn.recv(1),b'')
        receipt=self.submit(client);self.assertTrue(self.done.wait(10))
        self.assertEqual(receipt['protocol'],'imortal-mailbox-input-received-v1')
        self.assertIs(self.results['completion']['enrollment_admitted'],True)
    def test_shutdown_failure_does_not_leak_worker_slot(self):
        self.start(maximum=1)
        with patch.object(self.server,'shutdown_request',side_effect=OSError('synthetic close error')),patch('threading.excepthook'):
            with socket.create_connection(self.server.server_address,timeout=3) as raw:
                with self.context.wrap_socket(raw,server_hostname='operator.example.invalid') as conn:
                    data=canonical(dict(protocol='wrong',binding={}))
                    conn.settimeout(3);conn.sendall(struct.pack('!I',len(data))+data)
                    self.assertEqual(conn.recv(1),b'')
            deadline=time.monotonic()+2
            while not self.server._slots.acquire(blocking=False):
                if time.monotonic()>=deadline:self.fail('shutdown failure leaked worker slot')
                threading.Event().wait(0.01)
            self.server._slots.release()
    def test_unapproved_peer_gets_no_proof_or_input(self):
        with self.assertRaises(CustodyDenied):self.submit(self.start('foreign-peer'))
        self.assertTrue(self.done.wait(10));self.assertFalse(self.inputs._entries)
        self.assertEqual(self.results['root_state'],'uncertain')
    def test_revoked_release_not_served(self):
        client=self.start();self.status_transport.approved=False
        with self.assertRaises(CustodyDenied):self.submit(client)
        self.assertTrue(self.done.wait(10));self.assertFalse(self.inputs._entries)
        self.assertEqual(self.results['root_state'],'uncertain')
    def test_factory_cannot_replace_typed_request(self):
        with self.assertRaises(CustodyDenied):self.submit(self.start('fake-request'))
        self.assertEqual(len(self.calls),1);self.assertFalse(self.inputs._entries)
    def bad_initial(self,data):
        self.start()
        with socket.create_connection(self.server.server_address,timeout=3) as raw:
            with self.context.wrap_socket(raw,server_hostname='operator.example.invalid') as conn:
                conn.settimeout(3);conn.sendall(data)
                self.assertEqual(conn.recv(1),b'')
        self.assertEqual(self.calls,[])
    def test_oversized_initial_frame_never_opens_root_context(self):self.bad_initial(struct.pack('!I',65537))
    def test_wrong_initial_protocol_never_opens_root_context(self):
        data=canonical(dict(protocol='wrong',binding={}))
        self.bad_initial(struct.pack('!I',len(data))+data)
    def test_insecure_context_denied_before_bind(self):
        self.server_context.verify_mode=ssl.CERT_NONE
        with self.assertRaises(CustodyDenied):mailbox_input_server(('127.0.0.1',0),context=self.server_context,request_factory=lambda:None)
    def test_explicit_private_bind_and_bounded_slots_required(self):
        for address,maximum in [(('0.0.0.0',0),4),(('8.8.8.8',0),4),(('localhost',0),4),(('127.0.0.1',0),True),(('127.0.0.1',0),0),(('127.0.0.1',0),17)]:
            with self.assertRaises(CustodyDenied):mailbox_input_server(address,context=self.server_context,request_factory=lambda:None,max_connections=maximum)
    def test_handshake_consumes_slot_and_excess_connection_is_closed(self):
        self.start(maximum=1)
        with socket.create_connection(self.server.server_address,timeout=3) as held:
            deadline=time.monotonic()+2
            while True:
                if not self.server._slots.acquire(blocking=False):break
                self.server._slots.release()
                if time.monotonic()>=deadline:self.fail('listener slot not acquired')
                threading.Event().wait(0.01)
            with socket.create_connection(self.server.server_address,timeout=3) as excess:
                excess.settimeout(3);self.assertEqual(excess.recv(1),b'')
            self.assertEqual(self.calls,[])

if __name__=='__main__':unittest.main()
