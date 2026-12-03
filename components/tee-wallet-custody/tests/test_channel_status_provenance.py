"""Actual root signatures/journals/provenance and mTLS; fake SNP/KMS/key authority."""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import ssl
import threading
import unittest
from cryptography.hazmat.primitives import hashes
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.google_hsm import GoogleHsmDigestSigner,P256SignatureProfile
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.operation_authority import UserOperationAuthority
from imortal_custody.channel_status_service import ChannelReleaseStatusProtocol,GoogleHsmChannelStatusSigner
from imortal_custody.channel_status_provenance import ChannelStatusProvenance,ChannelStatusProofIndex,proof_slot
from imortal_custody.channel_status_tls import ChannelStatusTlsTransport,channel_status_server,PATH
from imortal_custody.release_status import SignedChannelReleaseAuthority
import test_channel_status_publisher as publisher_fixture
import test_google_hsm as kms
import test_trading_gateway_tls as tls_fixture


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        publisher_fixture.Tests.setUpClass();tls_fixture.GatewayTlsTests.setUpClass()
    @classmethod
    def tearDownClass(cls):tls_fixture.GatewayTlsTests.tearDownClass()
    def setUp(self):
        self.f=publisher_fixture.Tests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.plan=self.f.prepare();self.f.publisher().publish(**self.plan)
        self.record=deepcopy(self.f.current());self.hsm=kms.GoogleHsmTests();self.hsm.setUp()
        self.clock=self.f.f.authority.clock;self.peer='f'*64;self.allowed=True;self.key_calls=[];self.authorizations=[];self.revoke_on_key_check=False
        self.profile=P256SignatureProfile(public_key_der=self.hsm.der,version=kms.VERSION,role='release')
        self.clients={self.peer:frozenset({self.f.slot})}
        self.provenance=ChannelStatusProvenance(proofs=self.f.proofs,profile=self.profile,
            clients=self.clients,key_authority=self.key_authority,clock=self.clock)
        def resolve(context):
            result=self.provenance.resolve(context);self.authorizations.append(deepcopy(result));return result
        self.hsm.signer.verify_provenance=self.provenance.verify
        signer=GoogleHsmChannelStatusSigner(signer=self.hsm.signer,profile=self.profile,
            resolve_authorization=resolve,clock=self.clock)
        self.server=ChannelReleaseStatusProtocol(journal=self.f.journal,signer=signer,clients=self.clients,clock=self.clock)
        outer=self
        class Transport:
            def exchange(_,request):return outer.server.handle(request,outer.peer)
        self.client=SignedChannelReleaseAuthority(transport=Transport(),signature_profile=self.profile,clock=self.clock,minimum_revision=1)
    def key_authority(self,*arguments):
        self.key_calls.append(True)
        if self.revoke_on_key_check:self.f.f.current=False
        return self.allowed # Separate software-only workload authority fixture.
    def check(self):return self.client.verify_current(**self.f.binding,now=self.f.f.now)

    def test_publisher_index_real_root_provenance_and_signed_client(self):
        self.assertIs(self.check(),True);self.assertEqual([c[1] for c in self.hsm.calls],['metadata','sign'])
        self.assertEqual(self.authorizations[0]['publication_ref'],proof_slot(digest(self.record)))
        self.assertEqual(len(self.key_calls),3)

    def test_approved_row_with_revoked_root_cannot_sign(self):
        self.f.f.current=False
        self.assertEqual(self.f.current()['state'],'release-approved')
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.key_calls,[]);self.assertEqual(self.hsm.calls,[])

    def test_actual_key_authority_remains_mandatory(self):
        self.allowed=False
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(len(self.key_calls),1);self.assertEqual(self.hsm.calls,[])

    def test_root_revoked_during_key_authorization_stops_before_kms(self):
        self.revoke_on_key_check=True
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(len(self.key_calls),1);self.assertEqual(self.hsm.calls,[])

    def test_proof_anchor_divergence_denies_before_key_authority(self):
        self.f.f.anchor.db.execute('UPDATE checkpoints SET head=? WHERE stream=?',('0'*64,'8'*64))
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.key_calls,[]);self.assertEqual(self.hsm.calls,[])

    def test_wrong_completed_root_operation_is_not_a_proof(self):
        slot=proof_slot(digest(self.record));event=deepcopy(self.f.index.current(slot))
        event['operation']['resource_digest']='0'*64;self.f.index._append(lambda _:event)
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.key_calls,[]);self.assertEqual(self.hsm.calls,[])

    def test_indexed_proof_cannot_serve_pending_status(self):
        pending={**self.record,'state':'release-pending','publication_digest':digest(self.plan['plan'])}
        self.f.journal._append(lambda _:pending)
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.hsm.calls,[])

    def test_stale_authorization_cannot_sign_after_real_republication(self):
        self.check();authorization=self.authorizations[0];self.hsm.calls.clear()
        args=self.f.prepare(state='release-revoked',expected=1,previous=digest(self.record),intent='6')
        self.f.publisher().publish(**args)
        with self.assertRaises(CustodyDenied):self.provenance.verify(self.profile.fingerprint,authorization,
            bytes.fromhex(authorization['context']['signing_digest']))
        self.assertEqual(self.hsm.calls,[])

    def test_forged_signing_digest_and_peer_cannot_reuse_root_proof(self):
        self.check();authorization=deepcopy(self.authorizations[0]);self.key_calls.clear()
        authorization['context']['signing_digest']='0'*64
        with self.assertRaises(CustodyDenied):self.provenance.verify(self.profile.fingerprint,authorization,b'\0'*32)
        context=deepcopy(self.authorizations[0]['context']);context['peer_fingerprint']='1'*64
        with self.assertRaises(CustodyDenied):self.provenance.resolve(context)
        self.assertEqual(self.key_calls,[])

    def test_provider_objects_are_rejected_without_copy_hooks(self):
        calls=[]
        class Poison:
            def __deepcopy__(self,memo):calls.append(True);raise AssertionError('provider hook')
        with self.assertRaises(CustodyDenied):self.provenance.resolve({'extra':Poison()})
        self.assertEqual(calls,[]);self.assertEqual(self.hsm.calls,[])

    def test_expired_root_bounded_record_cannot_be_released(self):
        self.f.f.now=self.record['expires_at']
        with self.assertRaises(CustodyDenied):self.f.proofs.read_current(self.record)
        self.assertEqual(self.hsm.calls,[])

    def test_real_mtls_root_index_and_provenance_with_worker_owned_journals(self):
        peer=tls_fixture.GatewayTlsTests.certs['client'].fingerprint(hashes.SHA256()).hex()
        clients={peer:frozenset({self.f.slot})}
        @contextmanager
        def factory():
            opened=[]
            try:
                for original in (self.f.f.journal,self.f.index,self.f.journal):
                    opened.append(AuthorizationJournal(original.path,stream=original.stream,anchor=original.anchor))
                root,index,status=opened
                authority=UserOperationAuthority(journal=root,root_verifier=self.f.f.authority.root,
                    policy_digest=self.f.f.authority.policy,clock=self.clock)
                proofs=ChannelStatusProofIndex(authority=authority,journal=index,status_journal=status,
                    operator_digest=self.f.proofs.actor,publisher_workload_digest=self.f.proofs.workload)
                provenance=ChannelStatusProvenance(proofs=proofs,profile=self.profile,clients=clients,
                    key_authority=self.key_authority,clock=self.clock)
                raw=GoogleHsmDigestSigner(transport=self.hsm.signer.transport,version=kms.VERSION,
                    algorithm='EC_SIGN_P256_SHA256',public_key_der=self.hsm.der,verify_provenance=provenance.verify)
                signer=GoogleHsmChannelStatusSigner(signer=raw,profile=self.profile,
                    resolve_authorization=provenance.resolve,clock=self.clock)
                yield ChannelReleaseStatusProtocol(journal=status,signer=signer,clients=clients,clock=self.clock)
            finally:
                for journal in reversed(opened):journal.close()
        server=channel_status_server(('127.0.0.1',0),context=tls_fixture.GatewayTlsTests.server_context,
            protocol_factory=factory,peer_fingerprints=frozenset({peer}),max_connections=2)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            directory=Path(tls_fixture.GatewayTlsTests.tmp.name)
            context=ssl.create_default_context(cafile=str(directory/'ca.pem'));context.minimum_version=ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(str(directory/'client.pem'),str(directory/'client.key'))
            transport=ChannelStatusTlsTransport(endpoint=f'https://localhost:{server.server_port}'+PATH,
                peer_ip='127.0.0.1',context=context,
                server_certificate_sha256=tls_fixture.GatewayTlsTests.certs['server'].fingerprint(hashes.SHA256()).hex())
            client=SignedChannelReleaseAuthority(transport=transport,signature_profile=self.profile,clock=self.clock,minimum_revision=1)
            self.assertIs(client.verify_current(**self.f.binding,now=self.f.f.now),True)
        finally:server.shutdown();server.server_close();thread.join(2)
