"""Real software P256 possession signatures; attestation is explicitly synthetic."""
import base64
import copy
import unittest
from pathlib import Path
from unittest.mock import Mock
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
import test_operation_boundary as fixture
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.device_registry import ProtectedDeviceRegistry,RegistrationDeviceEvidence


class DeviceTests(unittest.TestCase):
    def setUp(self):
        fixture.OperationTests.setUp(self)
        self.anchor.enroll('6'*64,{'sequence':0,'head':GENESIS})
        self.directory=AuthorizationJournal(Path(self.tmp.name)/'devices',stream='6'*64,anchor=self.anchor,bootstrap=True)
        self.device_key=ec.generate_private_key(ec.SECP256R1())
        self.spki=base64.b64encode(self.device_key.public_key().public_bytes(serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        self.attestation=Mock();self.attestation.verify.return_value=True;self.attestation.is_current.return_value=True
        self.service=self.make_service();self.counter=0
    def make_service(self):
        return ProtectedDeviceRegistry(journal=self.directory,authority=self.authority,
            attestation=self.attestation,policy_digest='7'*64,clock=lambda:self.now)
    def tearDown(self):
        self.directory.close();fixture.OperationTests.tearDown(self)
    def request(self,action='enroll',revision=1,evidence=None):
        self.counter+=1
        evidence={'synthetic_attestation':'not-hardware'} if evidence is None and action=='enroll' else evidence or {}
        plan=self.service.describe(subject=self.subject,registration_ref='8'*64,action=action,revision=revision,
            intent_ref=digest({'intent':self.counter}),platform='linux',public_key_spki=self.spki,
            evidence_digest=digest(evidence),policy_digest='7'*64)
        challenge=self.authority.issue(subject=self.subject,operation='record.read' if action=='read' else 'record.write',
            resource_digest=digest(plan),workload_digest='2'*64,policy_revision=1,grant_revision=1)
        receipt=fixture.OperationTests.receipt(self,challenge)
        receipt['payload'].update(committed_at=self.now,expires_at=self.now+100)
        receipt['signature']=b64(self.key.sign(canonical(receipt['payload'])))
        signature=b''
        if action=='enroll':
            r,s=decode_dss_signature(self.device_key.sign(self.service.proof_message(plan,challenge),ec.ECDSA(hashes.SHA256())))
            signature=r.to_bytes(32)+s.to_bytes(32)
        return dict(plan=plan,challenge=challenge,root_receipt=receipt,evidence=evidence,signature=signature)
    def apply(self,action='enroll',revision=1):return self.service.apply(**self.request(action,revision))
    def bridge(self,event=None):
        event=event or self.service._load(self.subject['device_ref'])
        return RegistrationDeviceEvidence(registry=self.service).verify(action='verify-device',
            subject=self.subject,registration_ref='8'*64,previous_status='email-verified',now=self.now,
            evidence={'device_revision':event['revision'],'device_operation_id':event['operation_id']},authorize=lambda:None)
    def test_enroll_restart_read_and_no_owner_or_session(self):
        result=self.apply();self.assertEqual(result['status'],'active')
        self.assertFalse(result['owner_key_server_generated']);self.assertFalse(result['session_issued'])
        self.assertFalse(result['can_transact']);self.assertTrue(self.bridge())
        self.directory.close();self.directory=AuthorizationJournal(Path(self.tmp.name)/'devices',stream='6'*64,anchor=self.anchor)
        self.service=self.make_service();self.assertEqual(self.apply('read')['public_key_fingerprint'],result['public_key_fingerprint'])
        self.assertTrue(self.bridge())
        private=self.device_key.private_numbers().private_value.to_bytes(32)
        self.assertNotIn(private,(Path(self.tmp.name)/'devices').read_bytes())
    def test_signature_alone_does_not_prove_hardware(self):
        self.service.attestation=None
        with self.assertRaises(CustodyDenied):self.apply()
        self.assertIsNone(self.service._load(self.subject['device_ref']))
        self.service.attestation=self.attestation;self.attestation.verify.return_value=False
        with self.assertRaises(CustodyDenied):self.apply()
    def test_bad_signature_wrong_key_and_root_replay(self):
        request=self.request();request['signature']=bytes(64)
        with self.assertRaises(CustodyDenied):self.service.apply(**request)
        self.assertFalse(self.attestation.verify.called)
        good=self.request();self.service.apply(**good)
        with self.assertRaises(CustodyDenied):self.service.apply(**good)
    def test_wrong_signing_key_and_non_p256_spki_are_rejected(self):
        request=self.request()
        other=ec.generate_private_key(ec.SECP256R1())
        r,s=decode_dss_signature(other.sign(self.service.proof_message(request['plan'],request['challenge']),ec.ECDSA(hashes.SHA256())))
        request['signature']=r.to_bytes(32)+s.to_bytes(32)
        with self.assertRaises(CustodyDenied):self.service.apply(**request)
        other=ec.generate_private_key(ec.SECP384R1())
        self.spki=base64.b64encode(other.public_key().public_bytes(serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        with self.assertRaises(CustodyDenied):self.request()
    def test_secret_fields_are_rejected_before_attestation(self):
        for field in ['private_key','ownerPrivateKey','seed','mnemonic','password']:
            request=self.request(evidence={'nested':{field:'DO-NOT-ACCEPT'}})
            with self.assertRaises(CustodyDenied):self.service.apply(**request)
        self.assertFalse(self.attestation.verify.called)
    def test_signature_is_bound_to_fresh_request_nonce(self):
        first=self.request();second=self.request();second['signature']=first['signature']
        with self.assertRaises(CustodyDenied):self.service.apply(**second)
    def test_evidence_and_root_plan_tampering(self):
        request=self.request();request['evidence']['synthetic_attestation']='changed'
        with self.assertRaises(CustodyDenied):self.service.apply(**request)
        request=self.request();request['plan']['platform']='android'
        with self.assertRaises(CustodyDenied):self.service.apply(**request)
    def test_same_public_key_cannot_be_enrolled_for_other_device_or_account(self):
        self.apply();self.subject['device_ref']='1'*64;self.subject['account_ref']='2'*64
        with self.assertRaises(CustodyDenied):self.apply()
    def test_existing_binding_cannot_be_overwritten(self):
        self.apply()
        with self.assertRaises(CustodyDenied):self.apply()
        self.subject['account_ref']='1'*64
        with self.assertRaises(CustodyDenied):self.apply('revoke',2)
    def test_revocation_is_terminal_and_old_evidence_rejected(self):
        self.apply();old=self.service._load(self.subject['device_ref'])
        self.assertEqual(self.apply('revoke',2)['status'],'revoked')
        self.assertFalse(self.bridge(old));self.assertFalse(self.bridge())
        with self.assertRaises(CustodyDenied):self.apply('enroll',3)
        with self.assertRaises(CustodyDenied):self.apply('revoke',3)
    def test_stale_policy_and_live_attestation_revocation_block_bridge(self):
        self.apply();self.attestation.is_current.return_value=False;self.assertFalse(self.bridge())
        self.attestation.is_current.return_value=True;self.service.policy='9'*64;self.assertFalse(self.bridge())
    def test_revocation_during_attestation_and_time_rollback(self):
        def revoke(**kw):self.current=False;return True
        self.attestation.verify.side_effect=revoke
        with self.assertRaises(CustodyDenied):self.apply()
        self.current=True;self.attestation.verify.side_effect=None;self.apply();self.now-=1
        with self.assertRaises(CustodyDenied):self.apply('read')
    def test_uncertain_anchor_cannot_publish_or_bridge(self):
        cas=self.anchor.compare_and_swap
        self.anchor.compare_and_swap=lambda stream,*args:False if stream=='6'*64 else cas(stream,*args)
        with self.assertRaises(CustodyDenied):self.apply()
        with self.assertRaises(CustodyDenied):self.bridge()
    def test_bridge_rejects_browser_boolean_and_stale_revision(self):
        self.apply();bridge=RegistrationDeviceEvidence(registry=self.service)
        for evidence in [{'hardwareVerified':True},{'device_revision':2,'device_operation_id':'1'*64}]:
            self.assertFalse(bridge.verify(action='verify-device',subject=self.subject,registration_ref='8'*64,
                evidence=evidence,previous_status='email-verified',now=self.now,authorize=lambda:None))


class LifecycleCompositionTests(unittest.TestCase):
    def test_committed_email_and_device_proofs_advance_without_wallet_activation(self):
        from test_registration_email_bridge import BridgeTests
        case=BridgeTests();case.setUp();devices=None
        try:
            case.anchor.enroll('4'*64,{'sequence':0,'head':GENESIS})
            devices=AuthorizationJournal(Path(case.tmp.name)/'device-registry',stream='4'*64,
                                         anchor=case.anchor,bootstrap=True)
            attestation=Mock();attestation.verify.return_value=True;attestation.is_current.return_value=True
            registry=ProtectedDeviceRegistry(journal=devices,authority=case.authority,attestation=attestation,
                                              policy_digest='9'*64,clock=lambda:case.now)
            # Preserve the actual HMAC-backed email bridge; only bootstrap is synthetic.
            case.reg.evidence=RegistrationDeviceEvidence(registry=registry,other_verifier=case.reg.evidence)
            case.reg_step('begin',1,{'bootstrap_ref':'1'*64});case.apply('register',1);case.apply('verify',2)
            case.reg_step('verify-email',2,case.proof())
            with self.assertRaises(CustodyDenied):case.reg_step('verify-device',3,{'hardwareVerified':True})
            key=ec.generate_private_key(ec.SECP256R1())
            spki=base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
            evidence={'synthetic':'attestation-fixture-only'}
            plan=registry.describe(subject=case.subject,registration_ref='7'*64,action='enroll',revision=1,
                intent_ref='3'*64,platform='android',public_key_spki=spki,evidence_digest=digest(evidence),policy_digest='9'*64)
            challenge=case.authority.issue(subject=case.subject,operation='record.write',resource_digest=digest(plan),
                workload_digest='2'*64,policy_revision=1,grant_revision=1)
            receipt=fixture.OperationTests.receipt(case,challenge)
            r,s=decode_dss_signature(key.sign(registry.proof_message(plan,challenge),ec.ECDSA(hashes.SHA256())))
            registry.apply(plan=plan,challenge=challenge,root_receipt=receipt,evidence=evidence,
                           signature=r.to_bytes(32)+s.to_bytes(32))
            event=registry._load(case.subject['device_ref'])
            proof={'device_revision':1,'device_operation_id':event['operation_id']}
            attestation.is_current.return_value=False
            with self.assertRaises(CustodyDenied):case.reg_step('verify-device',3,proof)
            attestation.is_current.return_value=True
            result=case.reg_step('verify-device',3,proof)
            self.assertEqual(result['status'],'device-verified');self.assertFalse(result['can_transact'])
            self.assertFalse(result['wallet_owner_key_server_generated'])
        finally:
            if devices is not None:devices.close()
            case.tearDown()
