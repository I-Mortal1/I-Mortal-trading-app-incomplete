"""Software roots/attestation only; no production credentials or hardware."""
import unittest
import uuid
from pathlib import Path
import secrets
from dataclasses import replace
import test_registration_composition as composed
import test_operation_boundary as roots
from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied, canonical, digest
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.private_records import RecordScope
from imortal_custody.session_policy import SessionPolicy, SessionBinding, create_state, transition
from imortal_custody.session_store import ProtectedSessionStore


class SessionStoreTests(unittest.TestCase):
    setUpClass=composed.CompositionTests.__dict__['setUpClass']
    collect=composed.CompositionTests.collect
    make_gate=composed.CompositionTests.make_gate

    def setUp(self):
        composed.CompositionTests.setUp(self)
        self.anchor.enroll('7'*64, {'sequence':0,'head':GENESIS})
        self.path=Path(self.tmp.name)/'sessions'
        self.sessions=AuthorizationJournal(self.path,stream='7'*64,anchor=self.anchor,bootstrap=True)
        self.policy=SessionPolicy('a'*64,20,60)
        self.binding=SessionBinding(**self.subject,credential_revision=1,device_revision=1,authorization_epoch=1)
        self.state=create_state(binding=self.binding,policy=self.policy,token=b'x'*32,now=self.now)

    def tearDown(self):
        self.sessions.close()
        composed.CompositionTests.tearDown(self)

    def service(self):
        return ProtectedSessionStore(journal=self.sessions,authority=self.make_gate(),codec=self.providers.codec,
            resolve_scope=lambda s,r:RecordScope(str(uuid.UUID('9'*32)),str(uuid.uuid5(uuid.NAMESPACE_URL,'session:'+s)),
                                                str(uuid.UUID('8'*32)),r,'profile'))

    def request(self, service, plan, operation='record.write', subject=None):
        challenge=service.authority.issue(subject=subject or self.subject,operation=operation,
            resource_digest=digest(plan),workload_digest='c'*64,policy_revision=1,grant_revision=1)
        receipt=roots.OperationTests.receipt(self,challenge)
        receipt['payload']['workload_digest']='c'*64
        receipt['signature']=b64(self.key.sign(canonical(receipt['payload'])))
        return dict(challenge=challenge,root_receipt=receipt)

    def save(self,state=None,previous=None):
        state=state or self.state
        service=self.service()
        intent=secrets.token_hex(32)
        request=self.request(service,service.write_plan(state=state,previous=previous,intent_ref=intent))
        return service.save(state=state,previous=previous,intent_ref=intent,**request)

    def read(self):
        service=self.service()
        plan={'protocol':'imortal-session-read-v1','session_ref':self.binding.session_ref,'subject_digest':digest(self.subject),'intent_ref':secrets.token_hex(32)}
        return service.read(session_ref=self.binding.session_ref,subject=self.subject,intent_ref=plan['intent_ref'],
                            **self.request(service,plan,'record.read'))

    def test_encrypted_restart_safe_create_read(self):
        result=self.save()
        self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact'])
        self.sessions.close()
        self.sessions=AuthorizationJournal(self.path,stream='7'*64,anchor=self.anchor)
        self.assertEqual(self.read(),self.state)
        self.assertNotIn(self.state.token_digest.encode(),self.path.read_bytes())
        self.assertNotIn(b'x'*32,self.path.read_bytes())
        self.assertNotIn('token_digest',str(result))

    def test_rotation_cas_old_token_and_logout_terminal(self):
        self.save()
        new=transition(state=self.state,binding=self.binding,policy=self.policy,token=b'x'*32,
                       now=self.now+1,action='rotate',replacement_token=b'y'*32)
        self.save(new,self.state)
        with self.assertRaises(CustodyDenied):self.save(new,self.state)
        current=self.read()
        with self.assertRaises(CustodyDenied):
            transition(state=current,binding=self.binding,policy=self.policy,token=b'x'*32,now=self.now+1,action='validate')
        logout=transition(state=current,binding=self.binding,policy=self.policy,token=b'y'*32,now=self.now+2,action='logout')
        self.save(logout,current)
        self.assertTrue(self.read().revoked)
        with self.assertRaises(CustodyDenied):self.save(replace(logout,revoked=False,revision=4),logout)

    def test_forged_previous_and_cross_subject_are_denied(self):
        self.save()
        new=replace(self.state,revision=2,token_digest='b'*64)
        with self.assertRaises(CustodyDenied):self.save(new,replace(self.state,token_digest='f'*64))
        service=self.service();plan=service.write_plan(state=new,previous=self.state,intent_ref='e'*64)
        foreign={**self.subject,'account_ref':'f'*64}
        with self.assertRaises(CustodyDenied):
            service.save(state=new,previous=self.state,intent_ref='e'*64,**self.request(service,plan,subject=foreign))
        self.assertEqual(self.read(),self.state)

    def test_replay_and_changed_state_not_accepted(self):
        service=self.service();request=self.request(service,service.write_plan(state=self.state,previous=None,intent_ref='e'*64))
        service.save(state=self.state,previous=None,intent_ref='e'*64,**request)
        with self.assertRaises(CustodyDenied):service.save(state=self.state,previous=None,intent_ref='e'*64,**request)
        service=self.service();request=self.request(service,service.write_plan(state=self.state,previous=None,intent_ref='d'*64))
        with self.assertRaises(CustodyDenied):
            service.save(state=replace(self.state,token_digest='b'*64),previous=None,intent_ref='d'*64,**request)

    def test_uncertain_anchor_never_returns_success_or_overwrites(self):
        original=self.anchor.compare_and_swap
        self.anchor.compare_and_swap=lambda stream,*args:False if stream=='7'*64 else original(stream,*args)
        with self.assertRaises(CustodyDenied):self.save()
        with self.assertRaises(CustodyDenied):self.read()
        with self.assertRaises(CustodyDenied):self.save()

    def test_channel_loss_before_encryption_denies_commit(self):
        service=self.service();request=self.request(service,service.write_plan(state=self.state,previous=None,intent_ref='e'*64))
        self.channel.current_spki_digest.return_value='0'*64
        with self.assertRaises(CustodyDenied):service.save(state=self.state,previous=None,intent_ref='e'*64,**request)
        self.assertEqual(self.sessions._current()[0],0)
        self.release.release_record_dek.assert_not_called()

    def test_root_failure_after_storage_leaves_unusable_record(self):
        service=self.service();request=self.request(service,service.write_plan(state=self.state,previous=None,intent_ref='e'*64))
        original=service.authority.finish
        def fail(*args,**kwargs):
            if kwargs.get('result_digest') is not None:raise CustodyDenied('TEST_UNCERTAINTY')
            return original(*args,**kwargs)
        service.authority.finish=fail
        with self.assertRaises(CustodyDenied):service.save(state=self.state,previous=None,intent_ref='e'*64,**request)
        with self.assertRaises(CustodyDenied):self.read()
        with self.assertRaises(CustodyDenied):self.save()

    def test_successor_cannot_extend_absolute_expiry_or_rebind(self):
        for changed in ({'absolute_expiry':1061},{'issued_at':999},{'policy_digest':'f'*64},
                        {'binding':replace(self.binding,device_revision=2)}):
            with self.subTest(changed=changed),self.assertRaises(CustodyDenied):
                self.service().write_plan(state=replace(self.state,revision=2,**changed),previous=self.state,intent_ref='e'*64)

    def test_competing_update_between_load_and_append_has_one_winner(self):
        self.save()
        winner=replace(self.state,revision=2,token_digest='b'*64)
        loser=replace(self.state,revision=2,token_digest='c'*64)
        original=self.providers.codec.seal
        competing=[False]
        def race(scope,value):
            if not competing[0]:
                competing[0]=True
                self.save(winner,self.state)
            return original(scope,value)
        self.providers.codec.seal=race
        try:
            with self.assertRaises(CustodyDenied):self.save(loser,self.state)
        finally:
            self.providers.codec.seal=original
        self.assertEqual(self.read(),winner)

    def test_channel_loss_after_encryption_blocks_journal_write(self):
        service=self.service()
        request=self.request(service,service.write_plan(state=self.state,previous=None,intent_ref='e'*64))
        original=self.providers.codec.seal
        def revoke(scope,value):
            envelope=original(scope,value)
            self.channel.current_spki_digest.return_value='0'*64
            return envelope
        self.providers.codec.seal=revoke
        try:
            with self.assertRaises(CustodyDenied):
                service.save(state=self.state,previous=None,intent_ref='e'*64,**request)
        finally:
            self.providers.codec.seal=original
        self.assertEqual(self.sessions._current()[0],0)
