"""Development checkpoint and software KMS fixture; no hardware acceptance."""
import copy,unittest
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody.google_hsm import P256SignatureProfile
from imortal_custody.checkpoint import b64
from imortal_custody.native_registry_protocol import (GoogleHsmNativeReferenceReceiptSigner,
    NativeReferenceRegistryProtocol,SignedNativeReferenceRegistryClient)
import test_native_reference_registry as registry_fixtures
import test_google_hsm as google_fixtures

class NativeRegistryProtocolTests(unittest.TestCase):
    def setUp(self):
        self.f=registry_fixtures.NativeReferenceRegistryTests();self.f.setUp();self.hsm=google_fixtures.GoogleHsmTests();self.hsm.setUp()
        self.now=1000;self.admitted=True;self.allowed_sign=True;self.peer='7'*64;self.change=None;self.cached=None
        self.profile=P256SignatureProfile(public_key_der=self.hsm.der,version=google_fixtures.VERSION,role='checkpoint')
        self.signer=GoogleHsmNativeReferenceReceiptSigner(signer=self.hsm.signer,profile=self.profile,
            resolve_authorization=lambda *_:'software-fixture-authorization' if self.allowed_sign else None)
        self.protocol=NativeReferenceRegistryProtocol(registry=self.f.registry,signer=self.signer,
            signature_profile=self.profile,clients={self.peer:['1'*64]},clock=lambda:self.now)
        outer=self
        class Transport:
            def exchange(_,request):
                wire=outer.protocol.handle(request,outer.peer);outer.cached=copy.deepcopy(wire)
                if outer.change:return outer.change(wire)
                return wire
        self.client=SignedNativeReferenceRegistryClient(transport=Transport(),signature_profile=self.profile,
            engine_binding='1'*64,receipt_key_ref='2'*64,receipt_public_key_digest='3'*64,
            clock=lambda:self.now,current=lambda:self.admitted)
    def tearDown(self):self.f.tearDown()
    def test_signed_commit_current_snapshot_and_revoke(self):
        record=self.f.record();self.assertTrue(self.client.commit(record));self.assertTrue(self.client.current(record))
        self.assertEqual(self.client.snapshot()['records'],[record]);self.assertTrue(self.client.revoke(record))
        self.assertEqual(self.client.snapshot()['records'],[])
    def test_unknown_peer_cannot_commit(self):
        self.peer='8'*64
        with self.assertRaises(CustodyDenied):self.client.commit(self.f.record())
        self.assertEqual(self.f.journal._current()[0],0)
    def test_response_replay_with_different_nonce_denies(self):
        self.client.snapshot();cached=self.cached
        self.client.transport.exchange=lambda _:cached
        with self.assertRaises(CustodyDenied):self.client.snapshot()
    def test_response_signature_tamper_denies(self):
        def mutate(wire):wire['payload']['nonce']='9'*64;return wire
        self.change=mutate
        with self.assertRaises(CustodyDenied):self.client.snapshot()
    def test_validly_signed_wrong_binding_and_time_fields_deny(self):
        for field,value in (('nonce','9'*64),('request_digest','9'*64),('engine_binding','9'*64),
            ('protocol','imortal-checkpoint-receipt-v1'),('action','commit'),('issued_at',True),
            ('expires_at',2000),('issued_at',999999)):
            def mutate(wire,field=field,value=value):
                wire['payload'][field]=value;wire['signature']=b64(self.signer.sign(canonical(wire['payload'])))
                return wire
            self.change=mutate
            with self.subTest(field=field,value=value),self.assertRaises(CustodyDenied):self.client.snapshot()
    def test_signed_invalid_snapshot_cannot_change_receipt_pin(self):
        def mutate(wire):
            wire['payload']['result']['receipt_key_ref']='9'*64
            wire['signature']=b64(self.signer.sign(canonical(wire['payload'])));return wire
        self.change=mutate
        with self.assertRaises(CustodyDenied):self.client.snapshot()
    def test_lost_response_does_not_retry_or_undo_commit(self):
        def lose(_):raise RuntimeError('synthetic response loss')
        self.change=lose;record=self.f.record()
        with self.assertRaises(CustodyDenied):self.client.commit(record)
        self.change=None;self.assertTrue(self.client.current(record))
        with self.assertRaises(CustodyDenied):self.client.commit(record)
    def test_signing_denial_after_commit_preserves_durable_record(self):
        self.allowed_sign=False;record=self.f.record()
        with self.assertRaises(CustodyDenied):self.client.commit(record)
        self.assertTrue(self.f.registry.current(record))
    def test_authority_revocation_after_response_withholds_result(self):
        def revoke(wire):self.admitted=False;return wire
        self.change=revoke
        with self.assertRaises(CustodyDenied):self.client.snapshot()
    def test_expired_response_and_clock_rollback_deny(self):
        for changed in (999,1016):
            self.now=1000
            def move(wire):self.now=changed;return wire
            self.change=move
            with self.assertRaises(CustodyDenied):self.client.snapshot()
    def test_final_admission_latency_cannot_extend_receipt_lifetime(self):
        calls=0
        def slow_admission():
            nonlocal calls
            calls+=1
            if calls==2:self.now+=16
            return True
        self.client.admitted=slow_admission
        with self.assertRaises(CustodyDenied):self.client.snapshot()
    def test_transport_request_mutation_does_not_rebind_challenge(self):
        def mutate(request):request['nonce']='9'*64;return self.protocol.handle(request,self.peer)
        self.client.transport.exchange=mutate
        with self.assertRaises(CustodyDenied):self.client.snapshot()
    def test_unknown_fields_and_wrong_protocol_deny_without_append(self):
        request={'protocol':'imortal-native-reference-request-v1','action':'commit','engine_binding':'1'*64,
            'nonce':'9'*64,'record':self.f.record()}
        for field,value in (('extra','forbidden'),('protocol','imortal-checkpoint-v1')):
            bad={**request,field:value}
            with self.assertRaises(CustodyDenied):self.protocol.handle(bad,self.peer)
        self.assertEqual(self.f.journal._current()[0],0)
    def test_profile_role_and_signer_protocol_are_closed(self):
        with self.assertRaises(CustodyDenied):self.signer.sign(canonical({'protocol':'imortal-checkpoint-receipt-v1'}))
        with self.assertRaises(CustodyDenied):
            SignedNativeReferenceRegistryClient(transport=self.client.transport,signature_profile=self.hsm.profile,
                engine_binding='1'*64,receipt_key_ref='2'*64,receipt_public_key_digest='3'*64,
                clock=lambda:self.now,current=lambda:True)
    def test_oversize_response_denies(self):
        self.change=lambda wire:{**wire,'padding':'x'*24577}
        with self.assertRaises(CustodyDenied):self.client.snapshot()
