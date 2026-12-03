"""Full root/workload checks with software TPM proofs and mocked native SNP/KMS."""
from copy import deepcopy
import hashlib
import unittest
from unittest.mock import patch
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.checkpoint import b64
from imortal_custody.google_hsm import GoogleHsmDigestSigner
from imortal_custody.channel_status_service import GoogleHsmChannelStatusSigner,ChannelReleaseStatusProtocol
from imortal_custody.channel_status_provenance import ChannelStatusProvenance
from imortal_custody.channel_status_provenance import proof_slot
from imortal_custody.channel_status_key_authority import ChannelStatusWorkloadKeyAuthority,describe_key_permission,permission_completion
from imortal_custody.release_status import SignedChannelReleaseAuthority
import test_channel_status_provenance as provenance_fixture
import test_operation_boundary as roots


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):provenance_fixture.Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):provenance_fixture.Tests.tearDownClass()
    def setUp(self):
        self.revoked=set();original=roots.RootReceiptVerifier
        def root(*args,**kwargs):
            current=kwargs['is_current']
            return original(*args,**{**kwargs,'is_current':lambda payload,now:current(payload,now) and payload['request_id'] not in self.revoked})
        with patch.object(roots,'RootReceiptVerifier',root):
            self.f=provenance_fixture.Tests();self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.tee=self.f.f.f;self.workload=self.tee.make_gate();self.slots=frozenset({self.f.f.slot})
        self.plan=describe_key_permission(profile=self.f.profile,workload_authority=self.workload,
            subject=self.tee.subject,status_slots=self.slots,operator_digest=digest(self.tee.subject),
            root_policy=self.tee.authority.policy,intent_ref='7'*64,expires_at=self.tee.now+20,hsm_evidence_digest='a'*64)
        self.operation=self.permission(self.plan)
        self.authority=self.build()
        provenance=ChannelStatusProvenance(proofs=self.f.f.proofs,profile=self.f.profile,
            clients=self.f.clients,key_authority=self.authority,clock=self.f.clock)
        raw=GoogleHsmDigestSigner(transport=self.f.hsm.signer.transport,version=self.f.hsm.signer.version,
            algorithm='EC_SIGN_P256_SHA256',public_key_der=self.f.hsm.der,verify_provenance=provenance.verify)
        signer=GoogleHsmChannelStatusSigner(signer=raw,profile=self.f.profile,
            resolve_authorization=provenance.resolve,clock=self.f.clock)
        server=ChannelReleaseStatusProtocol(journal=self.f.f.journal,signer=signer,clients=self.f.clients,clock=self.f.clock)
        outer=self
        class Transport:
            def exchange(_,request):return server.handle(request,outer.f.peer)
        self.client=SignedChannelReleaseAuthority(transport=Transport(),signature_profile=self.f.profile,clock=self.f.clock,minimum_revision=1)
        self.tee.collector.reset_mock()
    def permission(self,plan,complete=True):
        admin=self.tee.make_gate()
        challenge=admin.issue(subject=self.tee.subject,operation='record.write',resource_digest=digest(plan),
            workload_digest='c'*64,policy_revision=1,grant_revision=1)
        receipt=roots.OperationTests.receipt(self.tee,challenge)
        receipt['payload']['workload_digest']='c'*64;receipt['signature']=b64(self.tee.key.sign(canonical(receipt['payload'])))
        operation=admin.consume(challenge,receipt,resource_digest=digest(plan))
        if complete:admin.finish(operation,result_digest=permission_completion(plan))
        return operation
    def build(self,**changes):
        return ChannelStatusWorkloadKeyAuthority(**{**dict(authority=self.tee.authority,workload_authority=self.workload,
            profile=self.f.profile,subject=self.tee.subject,status_slots=self.slots,operator_digest=digest(self.tee.subject),
            plan=self.plan,operation=self.operation,hsm_evidence_digest='a'*64),**changes})
    def check(self):return self.client.verify_current(**self.f.f.binding,now=self.tee.now)

    def test_root_permitted_key_requires_three_fresh_measured_proofs(self):
        self.assertIs(self.check(),True)
        bindings=[call.kwargs['binding'] for call in self.tee.collector.collect.call_args_list]
        self.assertEqual(len(bindings),3);self.assertEqual(len({b['nonce'] for b in bindings}),3)
        self.assertEqual(len({b['request_digest'] for b in bindings}),1)
        self.assertEqual([c[1] for c in self.f.hsm.calls],['metadata','sign'])

    def test_separate_key_permission_revocation_stops_before_kms(self):
        self.revoked.add(self.operation['request_id'])
        self.assertIsNotNone(self.f.f.proofs.read_current(self.f.record))
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.f.hsm.calls,[])

    def test_workload_bootstrap_or_trust_revocation_stops_before_kms(self):
        self.tee.trusted=False
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.f.hsm.calls,[])

    def test_missing_hardware_verifier_never_uses_software_fallback(self):
        self.tee.native.stop()
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.f.hsm.calls,[])

    def test_wrong_enrolled_channel_stops_before_kms(self):
        self.tee.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.f.hsm.calls,[])

    def test_wrong_service_subject_stops_before_kms(self):
        self.tee.channel.current_subject.side_effect=lambda:{**self.tee.subject,'session_ref':'0'*64}
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.f.hsm.calls,[])

    def test_replayed_workload_proof_denies_before_private_sign(self):
        collect=self.tee.collect;cached=[]
        def replay(**kwargs):
            if not cached:cached.append(collect(**kwargs))
            return deepcopy(cached[0])
        self.tee.collector.collect.side_effect=replay
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual([c[1] for c in self.f.hsm.calls],['metadata'])

    def test_evidence_pin_or_permission_substitution_cannot_construct(self):
        with self.assertRaises(CustodyDenied):self.build(hsm_evidence_digest='b'*64)
        with self.assertRaises(CustodyDenied):self.build(plan={**self.plan,'status_slots':['0'*64]})
        self.assertEqual(self.f.hsm.calls,[])

    def test_uncompleted_permission_is_not_authorization(self):
        plan={**self.plan,'intent_ref':'8'*64};operation=self.permission(plan,complete=False)
        with self.assertRaises(CustodyDenied):self.build(plan=plan,operation=operation)
        self.assertEqual(self.f.hsm.calls,[])

    def test_expired_permission_stops_before_kms(self):
        self.tee.now=self.plan['expires_at']
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual(self.f.hsm.calls,[])

    def test_key_permission_revoked_during_metadata_stops_before_sign(self):
        self.f.hsm.change=lambda operation,_:self.revoked.add(self.operation['request_id']) if operation=='metadata' else None
        with self.assertRaises(CustodyDenied):self.check()
        self.assertEqual([c[1] for c in self.f.hsm.calls],['metadata'])

    def test_valid_root_permission_for_other_status_slot_cannot_authorize(self):
        slots=frozenset({'0'*64})
        plan=describe_key_permission(profile=self.f.profile,workload_authority=self.workload,
            subject=self.tee.subject,status_slots=slots,operator_digest=digest(self.tee.subject),
            root_policy=self.tee.authority.policy,intent_ref='8'*64,expires_at=self.tee.now+20,hsm_evidence_digest='a'*64)
        operation=self.permission(plan)
        authority=self.build(status_slots=slots,plan=plan,operation=operation)
        request=dict(protocol='imortal-channel-release-status-v1',binding=self.f.f.binding,nonce='9'*64,minimum_revision=1)
        payload=dict(protocol='imortal-channel-release-status-receipt-v1',nonce=request['nonce'],request_digest=digest(request),
            revision=1,approved=True,issued_at=self.tee.now,expires_at=self.tee.now+15)
        raw=canonical(payload);message=hashlib.sha256(self.f.profile.message(raw)).digest()
        context=dict(protocol='imortal-channel-status-signing-authorization-v1',request=request,record=self.f.record,
            payload=payload,peer_fingerprint=self.f.peer,payload_digest=hashlib.sha256(raw).hexdigest(),
            signing_digest=message.hex(),key_version=self.f.profile.version,key_fingerprint=self.f.profile.fingerprint)
        authorization=dict(protocol='imortal-root-bound-status-authorization-v1',context=context,
            publication_ref=proof_slot(digest(self.f.record)))
        with self.assertRaises(CustodyDenied):authority(self.f.profile.fingerprint,authorization,message)
        self.assertEqual(self.f.hsm.calls,[])
