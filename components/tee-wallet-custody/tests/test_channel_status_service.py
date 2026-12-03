"""Real anchored journal/signature verification; fake KMS and software witness."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.checkpoint import CheckpointStore
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.google_hsm import P256SignatureProfile,GoogleHsmScopedMessageSigner
from imortal_custody.release_status import SignedChannelReleaseAuthority
from imortal_custody.channel_status_service import ChannelReleaseStatusProtocol,GoogleHsmChannelStatusSigner,status_slot
import test_google_hsm as kms
from imortal_custody import channel_status_service as service_module


class Tests(unittest.TestCase):
    def setUp(self):
        self.now=1000;self.clock=lambda:self.now;self.allowed=True;self.contexts=[]
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        directory=Path(temporary.name)
        self.anchor=CheckpointStore(directory/'anchor',create=True,development_mode=True);self.addCleanup(self.anchor.close)
        self.anchor.enroll('a'*64,dict(sequence=0,head=GENESIS))
        self.journal=AuthorizationJournal(directory/'status',stream='a'*64,anchor=self.anchor,bootstrap=True)
        self.addCleanup(self.journal.close)
        self.binding=dict(origin='https://wallet.example.invalid',release_digest='b'*64,
            policy_digest='c'*64,workload_digest='d'*64,channel_spki_digest='e'*64)
        self.slot=status_slot(self.binding);self.peer='f'*64
        self.publish()
        self.hsm=kms.GoogleHsmTests();self.hsm.setUp()
        self.profile=P256SignatureProfile(public_key_der=self.hsm.der,version=kms.VERSION,role='release')
        def resolve(context):
            self.contexts.append(deepcopy(context))
            return deepcopy(context) if self.allowed else None
        def provenance(fingerprint,authorization,message_digest):
            return (self.allowed and self.hsm.allowed and type(authorization) is dict
                and fingerprint==self.profile.fingerprint
                and message_digest.hex()==authorization['signing_digest']
                and authorization['record']==self.journal.current(self.slot)
                and authorization['peer_fingerprint']==self.peer
                and self.now<authorization['payload']['expires_at'])
        self.hsm.signer.verify_provenance=provenance
        self.signer=GoogleHsmChannelStatusSigner(signer=self.hsm.signer,profile=self.profile,
            resolve_authorization=resolve,clock=self.clock)
        self.server=ChannelReleaseStatusProtocol(journal=self.journal,signer=self.signer,
            clients={self.peer:frozenset({self.slot})},clock=self.clock)
        outer=self
        class Transport:
            def exchange(_,request):return outer.server.handle(request,outer.peer)
        self.client=SignedChannelReleaseAuthority(transport=Transport(),signature_profile=self.profile,
            clock=self.clock,minimum_revision=1)

    def publish(self,state='release-approved',revision=1,expires=2000):
        self.event=dict(request_id=self.slot,state=state,binding=dict(self.binding),revision=revision,expires_at=expires)
        self.journal._append(lambda _:deepcopy(self.event)) # TEST-only publication.

    def request(self,**changes):
        return {**dict(protocol='imortal-channel-release-status-v1',binding=dict(self.binding),nonce='1'*64,minimum_revision=1),**changes}

    def check(self):return self.client.verify_current(**self.binding,now=self.now)

    def test_existing_signed_client_accepts_real_server_receipt(self):
        self.assertIs(self.check(),True)
        self.assertEqual([c[1] for c in self.hsm.calls],['metadata','sign'])
        self.assertEqual(self.contexts[0]['record'],self.event)
        self.assertEqual(self.contexts[0]['payload']['request_digest'],digest(self.contexts[0]['request']))

    def test_revocation_advances_client_floor_and_stale_reapproval_denies(self):
        self.publish('release-revoked',3)
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.client._revision,3)
        self.hsm.calls.clear();self.publish(revision=2)
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.hsm.calls,[])

    def test_unknown_peer_or_binding_denies_without_signing(self):
        with self.assertRaises(CustodyDenied):self.server.handle(self.request(),'0'*64)
        with self.assertRaises(CustodyDenied):self.server.handle(self.request(binding={**self.binding,'release_digest':'0'*64}),self.peer)
        self.assertEqual(self.hsm.calls,[])

    def test_unknown_expired_or_invalid_record_denies_without_signing(self):
        for changes in ({'expires_at':999},{'state':'locally-approved'},{'revision':True},{'revision':0}):
            event={**self.event,**changes};self.journal._append(lambda _:deepcopy(event))
            with self.assertRaises(CustodyDenied):self.server.handle(self.request(),self.peer)
        self.assertEqual(self.hsm.calls,[])

    def test_input_poison_and_unknown_fields_never_copied(self):
        class Poison:
            def __deepcopy__(self,memo):raise AssertionError('untrusted code ran')
        for changes in ({'extra':Poison()},{'binding':Poison()},{'nonce':Poison()},{'minimum_revision':True}):
            with self.assertRaises(CustodyDenied):self.server.handle(self.request(**changes),self.peer)
        self.assertEqual(self.hsm.calls,[])

    def test_no_authorization_stops_before_kms(self):
        self.allowed=False
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.hsm.calls,[])

    def test_revocation_during_kms_metadata_stops_before_signing(self):
        self.hsm.change=lambda operation,_:self.publish('release-revoked',2) if operation=='metadata' else None
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual([c[1] for c in self.hsm.calls],['metadata'])

    def test_expiry_during_kms_metadata_stops_before_signing(self):
        self.hsm.change=lambda operation,_:setattr(self,'now',1016) if operation=='metadata' else None
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual([c[1] for c in self.hsm.calls],['metadata'])

    def test_generic_release_signer_is_not_broadened(self):
        generic=GoogleHsmScopedMessageSigner(signer=self.hsm.signer,profile=self.profile,resolve_authorization=lambda *_:None)
        with self.assertRaises(CustodyDenied):generic.sign(canonical(dict(protocol='imortal-channel-release-status-receipt-v1')))
        self.assertEqual(self.hsm.calls,[])

    def test_scoped_signer_refuses_arbitrary_release_message(self):
        with self.assertRaises(CustodyDenied):self.signer.sign(dict(protocol='imortal-release-v1'),request=self.request(),record=self.event,peer_fingerprint=self.peer)
        self.assertEqual(self.hsm.calls,[])

    def test_mutated_clients_and_signer_denied(self):
        self.server.clients['0'*64]=frozenset({self.slot})
        with self.assertRaises(CustodyDenied):self.server.handle(self.request(),self.peer)
        self.assertEqual(self.hsm.calls,[])

    def test_anchor_divergence_denies_without_signing(self):
        self.anchor.db.execute('UPDATE checkpoints SET head=? WHERE stream=?',('0'*64,'a'*64))
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.hsm.calls,[])

    def test_signing_response_revocation_withholds_receipt(self):
        self.hsm.change=lambda operation,_:self.publish('release-revoked',2) if operation=='sign' else None
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual([c[1] for c in self.hsm.calls],['metadata','sign'])

    def test_receipt_expiry_bounded_by_published_record(self):
        self.publish(expires=1003)
        self.assertIs(self.check(),True)
        self.assertEqual(self.contexts[0]['payload']['expires_at'],1003)

    def test_slow_signing_authorization_stops_before_kms(self):
        tick=[1000.0]
        def resolve(_):tick[0]=1010.0;return {'synthetic':'authorization'}
        with patch.object(service_module.time,'monotonic',lambda:tick[0]):
            signer=GoogleHsmChannelStatusSigner(signer=self.hsm.signer,profile=self.profile,
                resolve_authorization=resolve,clock=self.clock)
            server=ChannelReleaseStatusProtocol(journal=self.journal,signer=signer,
                clients={self.peer:frozenset({self.slot})},clock=self.clock)
            with self.assertRaises(CustodyDenied):server.handle(self.request(),self.peer)
        self.assertEqual(self.hsm.calls,[])

    def test_slow_journal_read_stops_before_signing_authorization(self):
        tick=[1000.0];original=self.journal.current
        def read(slot):
            result=original(slot);tick[0]=1010.0;return result
        with patch.object(self.journal,'current',read),patch.object(service_module.time,'monotonic',lambda:tick[0]):
            server=ChannelReleaseStatusProtocol(journal=self.journal,signer=self.signer,
                clients={self.peer:frozenset({self.slot})},clock=self.clock)
            with self.assertRaises(CustodyDenied):server.handle(self.request(),self.peer)
        self.assertEqual(self.contexts,[]);self.assertEqual(self.hsm.calls,[])

    def test_string_subclasses_cannot_execute_copy_or_hash_hooks(self):
        calls=[]
        class Poison(str):
            def __deepcopy__(self,memo):calls.append('copy');return str(self)
            def __hash__(self):calls.append('hash');return super().__hash__()
        with self.assertRaises(CustodyDenied):self.server.handle(self.request(nonce=Poison('1'*64)),self.peer)
        with self.assertRaises(CustodyDenied):self.server.handle(self.request(),Poison(self.peer))
        self.assertEqual(calls,[]);self.assertEqual(self.hsm.calls,[])
