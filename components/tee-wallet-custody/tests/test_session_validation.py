"""Protected software fixtures only; native/SNP/MFA providers are synthetic."""
import secrets
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock
import test_account_devices as devices
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.private_records import RecordScope
from imortal_custody.session_policy import SessionPolicy,SessionBinding,ProtectedSessionInputs,create_state,transition
from imortal_custody.session_store import ProtectedSessionStore
from imortal_custody.session_validation import ProtectedSessionValidation


class SessionValidationTests(unittest.TestCase):
    setUpClass=devices.AccountDevicesTests.__dict__['setUpClass']
    collect=devices.AccountDevicesTests.collect
    make_gate=devices.AccountDevicesTests.make_gate
    enroll=devices.AccountDevicesTests.enroll
    root=devices.AccountDevicesTests.root
    sign=staticmethod(devices.AccountDevicesTests.sign)
    service=devices.AccountDevicesTests.service
    prepare=devices.AccountDevicesTests.prepare
    apply=devices.AccountDevicesTests.apply
    login_evidence=devices.AccountDevicesTests.login_evidence
    session_binding=devices.AccountDevicesTests.session_binding

    def setUp(self):
        devices.AccountDevicesTests.setUp(self)
        self.apply()
        request=self.factory.request()
        reference=self.factory.stage(kind='password',subject=self.subject,action='create',
            payload={'password':b'synthetic secure password'})
        plan=request.describe(kind='password',subject=self.subject,action='create',revision=1,
            intent_ref=reference,policy_digest=self.kwargs['current_password_policy'])
        challenge,receipt=self.root(request._gate,plan)
        request.apply(kind='password',plan=plan,challenge=challenge,root_receipt=receipt)
        self.password=self.factory.request()._services['password']
        self.policy=SessionPolicy('a'*64,20,60)
        self.token=b'x'*32
        self.binding=self.session_binding()
        self.state=create_state(binding=self.binding,policy=self.policy,token=self.token,now=self.now)
        self.anchor.enroll('8'*64,{'sequence':0,'head':GENESIS})
        self.session_journal=AuthorizationJournal(Path(self.tmp.name)/'sessions',stream='8'*64,anchor=self.anchor,bootstrap=True)
        self.inputs=ProtectedSessionInputs(clock=lambda:self.now)
        self.mfa=Mock();self.mfa.is_current_session.return_value=True
        self.save(self.state,None)

    def tearDown(self):
        self.inputs.close();self.session_journal.close()
        devices.AccountDevicesTests.tearDown(self)

    def sessions(self):
        return ProtectedSessionStore(journal=self.session_journal,authority=self.make_gate(),codec=self.providers.codec,
            resolve_scope=lambda ref,r:RecordScope(str(uuid.UUID('9'*32)),
                str(uuid.uuid5(uuid.NAMESPACE_URL,'session:'+ref)),str(uuid.UUID('8'*32)),r,'profile'))

    def save(self,state,previous):
        service=self.sessions();intent=secrets.token_hex(32)
        plan=service.write_plan(state=state,previous=previous,intent_ref=intent)
        challenge,receipt=self.root(service.authority,plan)
        return service.save(state=state,previous=previous,intent_ref=intent,challenge=challenge,root_receipt=receipt)

    def validator(self,**changes):
        kwargs=dict(authority=self.make_gate(),sessions=self.sessions(),members=self.service(),
            password=self.password,inputs=self.inputs,policy=self.policy,mfa=self.mfa,clock=lambda:self.now)
        return ProtectedSessionValidation(**{**kwargs,**changes})

    def request(self,token=None):
        service=self.validator()
        intent=service.stage(subject=self.subject,token=self.token if token is None else token)
        owned=self.inputs._entries[intent]['payload']['token']
        plan=service.describe(subject=self.subject,registration_ref='7'*64,session_revision=self.state.revision,
            intent_ref=intent,policy_digest=self.policy.fingerprint)
        challenge,receipt=self.root(service.authority,plan,'record.read')
        return service,dict(plan=plan,challenge=challenge,root_receipt=receipt),owned

    def validate(self,token=None):
        service,args,owned=self.request(token)
        try:return service.apply(**args)
        finally:self.assertEqual(owned,b'\0'*32)

    def test_valid_read_does_not_issue_token_extend_session_or_expose_secrets(self):
        before=self.session_journal._current()[0]
        result=self.validate()
        self.assertTrue(result['current']);self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact'])
        self.assertNotIn('token',str(result));self.assertNotIn('credential',str(result))
        self.assertEqual(self.session_journal._current()[0],before)
        self.assertFalse(result['wallet_recovery_required'])

    def test_replay_and_wrong_token_denied_and_buffers_wiped(self):
        with self.assertRaises(CustodyDenied):self.validate(b'y'*32)
        service,args,owned=self.request();service.apply(**args)
        self.assertEqual(owned,b'\0'*32)
        with self.assertRaises(CustodyDenied):service.apply(**args)

    def test_expiry_logout_and_rotated_token_denied(self):
        logged_out=transition(state=self.state,binding=self.binding,policy=self.policy,token=self.token,now=self.now,action='logout')
        self.save(logged_out,self.state);self.state=logged_out
        with self.assertRaises(CustodyDenied):self.validate()

    def test_expired_session_denied(self):
        self.now+=20
        with self.assertRaises(CustodyDenied):self.validate()

    def test_stale_membership_epoch_denied(self):
        self.apply('link',2,self.extra);self.apply('revoke',3,self.extra)
        with self.assertRaises(CustodyDenied):self.validate()

    def test_disabled_account_and_mfa_policy_denied(self):
        self.identity.is_enabled.return_value=False
        with self.assertRaises(CustodyDenied):self.validate()
        self.identity.is_enabled.return_value=True;self.mfa.is_current_session.return_value=False
        with self.assertRaises(CustodyDenied):self.validate()

    def test_password_policy_change_and_missing_mfa_provider_denied(self):
        self.providers.password_policy_authority.is_current.return_value=False
        with self.assertRaises(CustodyDenied):self.validate()
        with self.assertRaises(CustodyDenied):self.validator(mfa=None)

    def test_slow_mfa_cannot_extend_expiry(self):
        def expire(**kwargs):self.now+=20;return True
        self.mfa.is_current_session.side_effect=expire
        with self.assertRaises(CustodyDenied):self.validate()

    def test_session_rotation_during_mfa_denies_publication(self):
        def rotate(**kwargs):
            state=transition(state=self.state,binding=self.binding,policy=self.policy,token=self.token,
                now=self.now,action='rotate',replacement_token=b'y'*32)
            self.save(state,self.state)
            return True
        self.mfa.is_current_session.side_effect=rotate
        with self.assertRaises(CustodyDenied):self.validate()

    def test_wrong_subject_or_request_revision_and_channel_loss_denied(self):
        service,args,owned=self.request();args['plan']['session_revision']=2
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.inputs.close();self.inputs=ProtectedSessionInputs(clock=lambda:self.now)
        service,args,owned=self.request();self.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):service.apply(**args)

    def test_validation_input_staging_rejects_wrong_channel_and_action(self):
        service=self.validator();self.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):service.stage(subject=self.subject,token=self.token)
        with self.assertRaises(CustodyDenied):service.authority.session_input_authorizer(subject=self.subject,action='create')

    def test_actual_password_replacement_invalidates_old_session(self):
        service=self.password
        intent=service.inputs.stage(subject=self.subject,action='replace',
            payload={'password':b'synthetic secure password','new_password':b'synthetic replacement password'},
            authorize=service.authority.input_authorizer(subject=self.subject,action='replace'))
        plan=service.describe(subject=self.subject,action='replace',revision=2,
            intent_ref=intent,policy_digest=service.current_policy)
        challenge,receipt=self.root(service.authority,plan)
        service.apply(plan=plan,challenge=challenge,root_receipt=receipt)
        with self.assertRaises(CustodyDenied):self.validate()

    def test_completed_session_validation_cannot_publish_after_root_channel_loss(self):
        service,args,owned=self.request()
        finish=service.authority.finish
        def lose_channel(operation,**kwargs):
            result=finish(operation,**kwargs)
            if kwargs.get('result_digest') is not None:self.channel.current_spki_digest.return_value='0'*64
            return result
        service.authority.finish=lose_channel
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertEqual(owned,b'\0'*32)

    def test_rotated_token_is_rejected_even_with_current_session_revision(self):
        rotated=transition(state=self.state,binding=self.binding,policy=self.policy,token=self.token,
            now=self.now,action='rotate',replacement_token=b'y'*32)
        self.save(rotated,self.state);self.state=rotated
        with self.assertRaises(CustodyDenied):self.validate()
        self.token=b'y'*32
        self.assertTrue(self.validate()['current'])

    def test_mixed_workload_cannot_share_only_a_root_journal(self):
        from copy import copy
        foreign=self.factory.request()._services['password']
        foreign.authority._verifier=copy(foreign.authority._verifier)
        foreign.authority._verifier.channel='0'*64
        with self.assertRaises(CustodyDenied):self.validator(password=foreign)
