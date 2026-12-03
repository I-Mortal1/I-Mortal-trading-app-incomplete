"""Software signatures/enrollment only; email/QR providers are synthetic."""
from dataclasses import replace
import base64
import secrets
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
import test_registration_composition as composed
import test_operation_boundary as roots
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied, canonical, digest
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.private_records import RecordScope
from imortal_custody.device_registry import ProtectedDeviceRegistry
from imortal_custody.account_devices import ProtectedAccountDevices
from imortal_custody.session_store import ProtectedSessionStore
from imortal_custody.session_policy import SessionPolicy, SessionBinding, create_state, transition


class AccountDevicesTests(unittest.TestCase):
    setUpClass=composed.CompositionTests.__dict__['setUpClass']
    make_gate=composed.CompositionTests.make_gate

    def collect(self,**kwargs):
        token=composed.CompositionTests.collect(self,**kwargs)
        enrollment=token['workload_proof']['enrollment']
        enrollment['payload'].update(issued_at=self.now-10,expires_at=self.now+100)
        enrollment['signature']=b64(self.bootstrap.sign(canonical(enrollment['payload'])))
        return token

    def setUp(self):
        composed.CompositionTests.setUp(self)
        self.original=self.subject['device_ref'];self.extra='1'*64;self.replacement='2'*64
        self.keys={ref:ec.generate_private_key(ec.SECP256R1()) for ref in (self.original,self.extra,self.replacement)}
        self.registry=ProtectedDeviceRegistry(journal=self.stores['device'],authority=self.make_gate(),
            attestation=self.providers.platform_attestation,policy_digest='9'*64,clock=lambda:self.now)
        self.anchor.enroll('7'*64,{'sequence':0,'head':GENESIS})
        self.path=Path(self.tmp.name)/'account-devices'
        self.members=AuthorizationJournal(self.path,stream='7'*64,anchor=self.anchor,bootstrap=True)
        self.identity=Mock();self.identity.is_enabled.return_value=True
        self.identity.verify_initial.return_value=True;self.identity.consume_link.return_value=True
        self.recovery=Mock();self.recovery.consume_authorization.return_value=True
        for device in self.keys:self.enroll(device)
        self.subject['device_ref']=self.original

    def tearDown(self):
        self.members.close();composed.CompositionTests.tearDown(self)

    def service(self):
        return ProtectedAccountDevices(journal=self.members,authority=self.make_gate(),codec=self.providers.codec,
            resolve_scope=lambda a,r:RecordScope(str(uuid.UUID(a[:32])),str(uuid.uuid5(uuid.NAMESPACE_URL,'members:'+a)),
                                                str(uuid.UUID('8'*32)),r,'profile'),
            registry=self.registry,identity=self.identity,recovery=self.recovery,clock=lambda:self.now,
            recovery_delay_seconds=3600,recovery_window_seconds=3600)

    def root(self,gate,plan,operation='record.write'):
        challenge=gate.issue(subject=self.subject,operation=operation,resource_digest=digest(plan),
                             workload_digest='c'*64,policy_revision=1,grant_revision=1)
        receipt=roots.OperationTests.receipt(self,challenge)
        receipt['payload'].update(workload_digest='c'*64,committed_at=self.now,expires_at=self.now+100)
        receipt['signature']=b64(self.key.sign(canonical(receipt['payload'])))
        return challenge,receipt

    @staticmethod
    def sign(key,message):
        r,s=decode_dss_signature(key.sign(message,ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32)+s.to_bytes(32)

    def enroll(self,device):
        self.subject['device_ref']=device
        spki=base64.b64encode(self.keys[device].public_key().public_bytes(serialization.Encoding.DER,
                                                        serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        gate=self.make_gate()
        registry=ProtectedDeviceRegistry(journal=self.stores['device'],authority=gate,
            attestation=self.providers.platform_attestation,policy_digest='9'*64,clock=lambda:self.now)
        evidence={'synthetic_attestation':'not-hardware'}
        plan=registry.describe(subject=self.subject,registration_ref='7'*64,action='enroll',revision=1,
            intent_ref=secrets.token_hex(32),platform='linux',public_key_spki=spki,
            evidence_digest=digest(evidence),policy_digest='9'*64)
        challenge,receipt=self.root(gate,plan)
        registry.apply(plan=plan,challenge=challenge,root_receipt=receipt,evidence=evidence,
                       signature=self.sign(self.keys[device],registry.proof_message(plan,challenge)))

    def prepare(self,action,revision,target=None):
        service=self.service();target=target or self.original
        plan=service.describe(subject=self.subject,registration_ref='7'*64,action=action,revision=revision,
                              target_device_ref=target,intent_ref=secrets.token_hex(32),evidence_ref=secrets.token_hex(32),policy_digest=service.policy)
        challenge,receipt=self.root(service.authority,plan)
        args=dict(plan=plan,challenge=challenge,root_receipt=receipt)
        if action in {'initialize','link','revoke','cancel-recovery'}:
            args['actor_signature']=self.sign(self.keys[self.subject['device_ref']],service.proof_message(plan,challenge,'actor'))
        if action in {'initialize','link','request-recovery','complete-recovery'}:
            args['target_signature']=self.sign(self.keys[target],service.proof_message(plan,challenge,'target'))
        if action in {'request-recovery','complete-recovery'}:
            args['linked_device_proof']={'device_ref':self.extra,'signature':self.sign(self.keys[self.extra],service.proof_message(plan,challenge,'recovery-linked'))}
        return service,args

    def apply(self,action='initialize',revision=1,target=None):
        service,args=self.prepare(action,revision,target)
        return service.apply(**args)

    def login_evidence(self):
        return self.service().verified_for_login(subject=self.subject,registration_ref='7'*64,authorize=lambda:None)

    def test_logout_does_not_delete_device_and_new_session_can_be_created(self):
        self.apply()
        evidence=self.login_evidence()
        binding=SessionBinding(**self.subject,credential_revision=1,device_revision=evidence['device_revision'],
                               authorization_epoch=evidence['authorization_epoch'])
        policy=SessionPolicy('a'*64,20,60)
        state=create_state(binding=binding,policy=policy,token=b'x'*32,now=self.now)
        logged_out=transition(state=state,binding=binding,policy=policy,token=b'x'*32,now=self.now,action='logout')
        self.assertTrue(logged_out.revoked)
        self.anchor.enroll('8'*64,{'sequence':0,'head':GENESIS})
        sessions=AuthorizationJournal(Path(self.tmp.name)/'login-sessions',stream='8'*64,anchor=self.anchor,bootstrap=True)
        try:
            def save_session(current,previous):
                service=ProtectedSessionStore(journal=sessions,authority=self.make_gate(),codec=self.providers.codec,
                    resolve_scope=lambda ref,r:RecordScope(str(uuid.UUID('9'*32)),
                        str(uuid.uuid5(uuid.NAMESPACE_URL,'session:'+ref)),str(uuid.UUID('8'*32)),r,'profile'))
                intent=secrets.token_hex(32)
                plan=service.write_plan(state=current,previous=previous,intent_ref=intent)
                challenge,receipt=self.root(service.authority,plan)
                return service.save(state=current,previous=previous,intent_ref=intent,challenge=challenge,root_receipt=receipt)
            save_session(state,None)
            result=save_session(logged_out,state)
            self.assertTrue(result['revoked'])
        finally:
            sessions.close()
        self.assertIsNotNone(self.login_evidence())
        new_binding=SessionBinding(**{**self.subject,'session_ref':'8'*64},credential_revision=1,
                                   device_revision=1,authorization_epoch=1)
        self.assertFalse(create_state(binding=new_binding,policy=policy,token=b'y'*32,now=self.now).revoked)
        self.assertEqual(self.members._current()[0],1)

    def test_distinct_linked_device_can_login_after_restart(self):
        self.apply();result=self.apply('link',2,self.extra)
        self.assertFalse(result['private_key_uploaded']);self.assertFalse(result['can_transact'])
        self.assertNotEqual(self.registry._load(self.original)['public_key_fingerprint'],
                            self.registry._load(self.extra)['public_key_fingerprint'])
        self.members.close();self.members=AuthorizationJournal(self.path,stream='7'*64,anchor=self.anchor)
        self.subject['device_ref']=self.extra
        self.assertIsNotNone(self.login_evidence())
        self.subject['device_ref']=self.replacement
        self.assertIsNone(self.login_evidence())
        for key in self.keys.values():
            self.assertNotIn(key.private_numbers().private_value.to_bytes(32),self.path.read_bytes())

    def test_qr_without_both_possession_signatures_or_consumed_invitation_denied(self):
        self.apply()
        for role in ('actor_signature','target_signature'):
            service,args=self.prepare('link',2,self.extra);args[role]=b''
            with self.assertRaises(CustodyDenied):service.apply(**args)
        self.identity.consume_link.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('link',2,self.extra)
        self.subject['device_ref']=self.extra
        self.assertIsNone(self.login_evidence())

    def test_replayed_qr_signature_and_cross_key_signature_denied(self):
        self.apply();first,args=self.prepare('link',2,self.extra)
        second,new=self.prepare('link',2,self.extra)
        new['target_signature']=args['target_signature']
        with self.assertRaises(CustodyDenied):second.apply(**new)
        first.apply(**args)
        with self.assertRaises(CustodyDenied):first.apply(**args)

    def test_revoke_invalidates_membership_and_all_session_epochs(self):
        self.apply();self.apply('link',2,self.extra)
        result=self.apply('revoke',3,self.extra)
        self.assertEqual(result['authorization_epoch'],2)
        self.subject['device_ref']=self.extra
        self.assertIsNone(self.login_evidence())
        with self.assertRaises(CustodyDenied):self.apply('link',4,self.replacement)
        self.subject['device_ref']=self.original
        with self.assertRaises(CustodyDenied):self.apply('link',4,self.extra)

    def test_email_recovery_requires_delay_and_fresh_second_authorization(self):
        self.apply();self.apply('link',2,self.extra)
        self.subject['device_ref']=self.replacement
        pending=self.apply('request-recovery',3,self.replacement)
        self.assertTrue(pending['recovery_pending']);self.assertIsNone(self.login_evidence())
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',4,self.replacement)
        self.now+=3599
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',4,self.replacement)
        self.assertIsNone(self.login_evidence())
        self.now+=1
        self.recovery.consume_authorization.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',4,self.replacement)
        self.recovery.consume_authorization.return_value=True
        result=self.apply('complete-recovery',4,self.replacement)
        self.assertFalse(result['wallet_owner_changed']);self.assertFalse(result['can_transact'])
        self.assertEqual(result['authorization_epoch'],2)
        self.assertIsNotNone(self.login_evidence())
        self.subject['device_ref']=self.original;self.assertIsNone(self.login_evidence())
        self.subject['device_ref']=self.extra;self.assertIsNotNone(self.login_evidence())
        calls=self.recovery.consume_authorization.call_args_list
        self.assertNotEqual(calls[0].kwargs['evidence_ref'],calls[-1].kwargs['evidence_ref'])
        self.assertEqual(calls[-1].kwargs['target']['public_key_fingerprint'],self.registry._load(self.replacement)['public_key_fingerprint'])

    def test_existing_device_can_cancel_recovery_and_foreign_target_cannot_complete(self):
        self.apply();self.apply('link',2,self.extra);self.subject['device_ref']=self.replacement
        self.apply('request-recovery',3,self.replacement)
        self.subject['device_ref']=self.extra;self.now+=3600
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',4,self.extra)
        self.subject['device_ref']=self.original
        self.apply('cancel-recovery',4,self.replacement)
        self.subject['device_ref']=self.replacement
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',5,self.replacement)

    def test_expired_recovery_cannot_complete(self):
        self.apply();self.apply('link',2,self.extra);self.subject['device_ref']=self.replacement
        self.apply('request-recovery',3,self.replacement);self.now+=7200
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',4,self.replacement)

    def test_missing_email_attestation_or_disabled_account_denied(self):
        self.apply();self.apply('link',2,self.extra);self.subject['device_ref']=self.replacement
        self.recovery.consume_authorization.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',3,self.replacement)
        self.recovery.consume_authorization.return_value=True
        self.providers.platform_attestation.is_current.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',3,self.replacement)
        self.providers.platform_attestation.is_current.return_value=True
        self.identity.is_enabled.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',3,self.replacement)

    def test_uncertain_anchor_denies_membership_and_no_key_material_in_plans(self):
        original=self.anchor.compare_and_swap
        self.anchor.compare_and_swap=lambda stream,*args:False if stream=='7'*64 else original(stream,*args)
        with self.assertRaises(CustodyDenied):self.apply()
        with self.assertRaises(CustodyDenied):self.login_evidence()
        with self.assertRaises(CustodyDenied):self.apply()

    def login_request(self,revision):
        service=self.service()
        plan=service.describe_login(subject=self.subject,registration_ref='7'*64,revision=revision,
                                    intent_ref=secrets.token_hex(32))
        challenge,receipt=self.root(service.authority,plan,'record.read')
        return service,dict(plan=plan,challenge=challenge,root_receipt=receipt,
            signature=self.sign(self.keys[self.subject['device_ref']],service.proof_message(plan,challenge,'actor')))

    def test_fresh_device_login_proof_after_logout_on_original_or_linked_device(self):
        self.apply();self.apply('link',2,self.extra)
        for device in (self.original,self.extra):
            self.subject['device_ref']=device
            service,args=self.login_request(2)
            result=service.prove_login(**args)
            self.assertTrue(result['device_possession_verified'])
            self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact'])
            with self.assertRaises(CustodyDenied):service.prove_login(**args)
            # Ending the caller's session does not remove this enrollment.
            self.subject['session_ref']=secrets.token_hex(32)
            service,args=self.login_request(2)
            self.assertTrue(service.prove_login(**args)['device_possession_verified'])

    def test_login_requires_actual_key_and_current_membership_revision(self):
        self.apply();service,args=self.login_request(1)
        args['signature']=self.sign(self.keys[self.extra],service.proof_message(args['plan'],args['challenge'],'actor'))
        with self.assertRaises(CustodyDenied):service.prove_login(**args)
        self.apply('link',2,self.extra)
        service,args=self.login_request(1)
        with self.assertRaises(CustodyDenied):service.prove_login(**args)
        self.subject['device_ref']=self.replacement
        service,args=self.login_request(2)
        with self.assertRaises(CustodyDenied):service.prove_login(**args)

    def test_login_proof_denies_provenance_loss_during_final_identity_check(self):
        self.apply();service,args=self.login_request(1)
        calls=0
        def lose_provenance(**kwargs):
            nonlocal calls
            calls+=1
            if calls==3:self.providers.platform_attestation.is_current.return_value=False
            return True
        self.identity.is_enabled.side_effect=lose_provenance
        with self.assertRaisesRegex(CustodyDenied,'ACCOUNT_DEVICE_LOGIN_DENIED_OR_UNCERTAIN'):
            service.prove_login(**args)
        self.assertEqual(calls,3)

    def test_login_proof_denies_registry_change_during_final_identity_check(self):
        self.apply();service,args=self.login_request(1)
        original=self.registry.journal.current;calls=0
        def change_registry(**kwargs):
            nonlocal calls
            calls+=1
            if calls==3:self.registry.journal.current=lambda key:None
            return True
        self.identity.is_enabled.side_effect=change_registry
        try:
            with self.assertRaisesRegex(CustodyDenied,'ACCOUNT_DEVICE_LOGIN_DENIED_OR_UNCERTAIN'):
                service.prove_login(**args)
            self.assertEqual(calls,3)
        finally:self.registry.journal.current=original

    def test_expired_pending_recovery_can_restart_with_fresh_email_and_proof(self):
        self.apply();self.apply('link',2,self.extra);self.subject['device_ref']=self.replacement
        self.apply('request-recovery',3,self.replacement)
        self.now+=7200
        result=self.apply('request-recovery',4,self.replacement)
        self.assertTrue(result['recovery_pending'])
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',5,self.replacement)
        self.now+=3600
        result=self.apply('complete-recovery',5,self.replacement)
        self.assertTrue(result['wallet_recovery_required'])

    def test_channel_loss_during_email_recovery_blocks_commit(self):
        self.apply();self.apply('link',2,self.extra);self.subject['device_ref']=self.replacement
        def revoke(**kwargs):
            self.channel.current_spki_digest.return_value='0'*64
            return True
        self.recovery.consume_authorization.side_effect=revoke
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',3,self.replacement)
        self.assertEqual(self.members._current()[0],2)

    def test_recovery_policy_cannot_be_substituted_and_time_cannot_roll_back(self):
        self.apply()
        service,args=self.prepare('link',2,self.extra)
        args['plan']['policy_digest']='0'*64
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.now+=1;self.apply('link',2,self.extra)
        self.now-=1
        with self.assertRaises(CustodyDenied):self.login_evidence()

    def test_device_provenance_loss_before_commit_blocks_membership_change(self):
        self.apply()
        def lose_provenance(**kwargs):
            self.providers.platform_attestation.is_current.return_value=False
            return True
        self.identity.consume_link.side_effect=lose_provenance
        with self.assertRaises(CustodyDenied):self.apply('link',2,self.extra)
        self.assertEqual(self.members._current()[0],1)

    def session_binding(self):
        evidence=self.login_evidence()
        return SessionBinding(**self.subject,credential_revision=1,
            device_revision=evidence['device_revision'],
            authorization_epoch=evidence['authorization_epoch'])

    def test_session_membership_rechecks_current_epoch_after_revocation(self):
        self.apply();self.apply('link',2,self.extra)
        binding=self.session_binding()
        service=self.service()
        check=lambda b:service.verify_session_membership(binding=b,
            registration_ref='7'*64,authorize=lambda:None)
        self.assertFalse(check(binding)['can_transact'])
        self.apply('revoke',3,self.extra)
        with self.assertRaises(CustodyDenied):check(binding)
        self.assertFalse(check(self.session_binding())['session_issued'])

    def test_session_membership_rejects_linked_device_after_revoke(self):
        self.apply();self.apply('link',2,self.extra)
        self.subject['device_ref']=self.extra;binding=self.session_binding()
        self.subject['device_ref']=self.original;self.apply('revoke',3,self.extra)
        with self.assertRaises(CustodyDenied):
            self.service().verify_session_membership(binding=binding,
                registration_ref='7'*64,authorize=lambda:None)

    def test_session_membership_checks_revision_disabled_identity_and_root_loss(self):
        self.apply();binding=self.session_binding();service=self.service()
        def check(b=binding,authorize=lambda:None):
            return service.verify_session_membership(binding=b,
                registration_ref='7'*64,authorize=authorize)
        for invalid in (replace(binding,device_revision=2),
                        replace(binding,authorization_epoch=2),None,{}):
            with self.assertRaises(CustodyDenied):check(invalid)
        self.identity.is_enabled.return_value=False
        with self.assertRaises(CustodyDenied):check()
        self.identity.is_enabled.return_value=True
        def denied():raise CustodyDenied('TEST_ROOT_REVOKED')
        with self.assertRaises(CustodyDenied):check(authorize=denied)
        with self.assertRaises(CustodyDenied):check(authorize=None)

    def test_session_membership_denies_provenance_loss_during_identity_check(self):
        self.apply();binding=self.session_binding()
        def lose_provenance(**kwargs):
            self.providers.platform_attestation.is_current.return_value=False
            return True
        self.identity.is_enabled.side_effect=lose_provenance
        with self.assertRaises(CustodyDenied):
            self.service().verify_session_membership(binding=binding,
                registration_ref='7'*64,authorize=lambda:None)

    def test_login_membership_denies_registry_change_during_identity_check(self):
        self.apply()
        original=self.registry.journal.current
        def change_registry(**kwargs):
            self.registry.journal.current=lambda key:None
            return True
        self.identity.is_enabled.side_effect=change_registry
        try:
            self.assertIsNone(self.login_evidence())
        finally:self.registry.journal.current=original

    def test_session_membership_never_restores_spending_after_email_recovery(self):
        self.apply();self.apply('link',2,self.extra);old=self.session_binding()
        self.subject['device_ref']=self.replacement
        self.apply('request-recovery',3,self.replacement)
        self.now+=3600;self.apply('complete-recovery',4,self.replacement)
        service=self.service()
        with self.assertRaises(CustodyDenied):
            service.verify_session_membership(binding=old,
                registration_ref='7'*64,authorize=lambda:None)
        result=service.verify_session_membership(binding=self.session_binding(),
            registration_ref='7'*64,authorize=lambda:None)
        self.assertTrue(result['wallet_recovery_required'])
        self.assertFalse(result['can_transact']);self.assertFalse(result['session_issued'])
