"""Software root/device signatures and development checkpoints, not hardware."""
import base64,hashlib,hmac,secrets,unittest
from pathlib import Path
from unittest.mock import Mock
import test_native_session_delivery as native
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.session_delivery import ProtectedSessionDelivery
from imortal_custody.session_validation import ProtectedSessionValidation
from imortal_custody.session_policy import transition
class Tests(native.NativeDeliveryTests):
    def setUp(self):
        super().setUp()
        self.anchor.enroll('0'*64,dict(sequence=0,head=GENESIS))
        self.delivery_journal=AuthorizationJournal(Path(self.tmp.name)/'deliveries',stream='0'*64,anchor=self.anchor,bootstrap=True)
    def tearDown(self):self.delivery_journal.close();super().tearDown()
    def controller(self,sessions):
        return ProtectedSessionDelivery(authority=self.make_gate(),sessions=sessions,journal=self.delivery_journal,clock=lambda:self.now)
    def sealed(self):
        issuer=self.ready();_,request,proof=self.recipient(issuer)
        secret=bytes(issuer._token);self.native_token=secret;controller=self.controller(issuer.sessions);intent=secrets.token_hex(32)
        challenge,receipt=self.root(controller.authority,controller.seal_plan(request=request,intent_ref=intent))
        envelope=controller.seal(issuer=issuer,request=request,device_signature=proof,intent_ref=intent,challenge=challenge,root_receipt=receipt)
        ack=base64.b64encode(hmac.digest(secret,b'I-MORTAL:NATIVE-SESSION-STORED:V1\n'+digest(envelope).encode(),'sha256')).decode()
        return issuer,request,envelope,ack
    def ack_request(self,issuer,request,envelope,ack):
        controller=self.controller(issuer.sessions)
        args=dict(subject=self.subject,request_digest=digest(request),envelope_digest=digest(envelope),acknowledgement=ack,intent_ref=secrets.token_hex(32))
        challenge,receipt=self.root(controller.authority,controller.ack_plan(**args))
        return controller,args,dict(challenge=challenge,root_receipt=receipt)
    def acknowledge(self,issuer,request,envelope,ack):
        c,a,r=self.ack_request(issuer,request,envelope,ack);return c,c.acknowledge(**a,**r)
    def test_ack_roundtrip_bound_to_session_and_no_bearer_issued(self):
        issuer,request,envelope,ack=self.sealed();event,_=issuer.sessions._load(self.subject['session_ref'])
        with self.assertRaises(CustodyDenied):self.controller(issuer.sessions).require_acknowledged(subject=self.subject,session_event=event)
        controller,result=self.acknowledge(issuer,request,envelope,ack)
        self.assertTrue(result['acknowledged']);self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact'])
        self.assertEqual(controller.require_acknowledged(subject=self.subject,session_event=event),result['activation_ref'])
        self.assertNotIn(ack.encode(),(Path(self.tmp.name)/'deliveries').read_bytes())
    def test_bad_ack_consumes_delivery_attempt(self):
        issuer,request,envelope,ack=self.sealed();bad=base64.b64encode(b'x'*32).decode()
        controller,args,receipt=self.ack_request(issuer,request,envelope,bad)
        with self.assertRaises(CustodyDenied):controller.acknowledge(**args,**receipt)
        with self.assertRaises(CustodyDenied):self.ack_request(issuer,request,envelope,ack)
    def test_ack_replay_denied(self):
        issuer,request,envelope,ack=self.sealed();controller,args,receipt=self.ack_request(issuer,request,envelope,ack)
        controller.acknowledge(**args,**receipt)
        with self.assertRaises(CustodyDenied):controller.acknowledge(**args,**receipt)
    def test_expired_ack_denied(self):
        issuer,request,envelope,ack=self.sealed();self.now+=10
        with self.assertRaises(CustodyDenied):self.ack_request(issuer,request,envelope,ack)
    def test_changed_ack_after_root_plan_denied(self):
        issuer,request,envelope,ack=self.sealed();controller,args,receipt=self.ack_request(issuer,request,envelope,ack)
        args['acknowledgement']=base64.b64encode(b'x'*32).decode()
        with self.assertRaises(CustodyDenied):controller.acknowledge(**args,**receipt)
    def test_wrong_package_cannot_be_acknowledged(self):
        issuer,request,envelope,ack=self.sealed();envelope['nonce']=base64.b64encode(b'x'*12).decode()
        with self.assertRaises(CustodyDenied):self.ack_request(issuer,request,envelope,ack)
    def test_ack_survives_controller_reconstruction(self):
        issuer,request,envelope,ack=self.sealed();self.acknowledge(issuer,request,envelope,ack)
        event,_=issuer.sessions._load(self.subject['session_ref'])
        self.assertEqual(len(self.controller(issuer.sessions).require_acknowledged(subject=self.subject,session_event=event)),64)
    def test_checkpoint_failure_during_ack_stays_unavailable(self):
        issuer,request,envelope,ack=self.sealed();controller,args,receipt=self.ack_request(issuer,request,envelope,ack)
        original=self.delivery_journal._append;calls=0
        def append(make):
            nonlocal calls
            calls+=1
            if calls==2:raise CustodyDenied('CHECKPOINT_LOST')
            return original(make)
        self.delivery_journal._append=append
        with self.assertRaises(CustodyDenied):controller.acknowledge(**args,**receipt)
        event,_=issuer.sessions._load(self.subject['session_ref'])
        with self.assertRaises(CustodyDenied):self.controller(issuer.sessions).require_acknowledged(subject=self.subject,session_event=event)
    def test_delivery_gate_blocks_validation_until_acknowledged(self):
        issuer,request,envelope,ack=self.sealed()
        self.mfa.is_current_session.return_value=True
        def validate():
            controller=self.controller(issuer.sessions)
            validator=ProtectedSessionValidation(authority=self.make_gate(),sessions=issuer.sessions,members=self.service(),password=self.password,
                inputs=self.inputs,policy=self.policy,mfa=self.mfa,clock=lambda:self.now,delivery=controller)
            intent=validator.stage(subject=self.subject,token=self.native_token)
            owned=self.inputs._entries[intent]['payload']['token']
            plan=validator.describe(subject=self.subject,registration_ref='7'*64,session_revision=1,intent_ref=intent,policy_digest=self.policy.fingerprint)
            challenge,receipt=self.root(validator.authority,plan,'record.read')
            try:return validator.apply(plan=plan,challenge=challenge,root_receipt=receipt)
            finally:self.assertEqual(owned,b'\0'*32)
        with self.assertRaises(CustodyDenied):validate()
        self.acknowledge(issuer,request,envelope,ack)
        self.assertTrue(validate()['current'])
    def test_ack_survives_journal_reopen(self):
        issuer,request,envelope,ack=self.sealed();self.acknowledge(issuer,request,envelope,ack)
        path=self.delivery_journal.path;self.delivery_journal.close()
        self.delivery_journal=AuthorizationJournal(path,stream='0'*64,anchor=self.anchor)
        event,_=issuer.sessions._load(self.subject['session_ref'])
        self.assertEqual(len(self.controller(issuer.sessions).require_acknowledged(subject=self.subject,session_event=event)),64)
    def test_delivery_deadline_does_not_shorten_acknowledged_session(self):
        issuer,request,envelope,ack=self.sealed();self.acknowledge(issuer,request,envelope,ack)
        self.now+=11
        event,_=issuer.sessions._load(self.subject['session_ref'])
        self.assertEqual(len(self.controller(issuer.sessions).require_acknowledged(subject=self.subject,session_event=event)),64)
    def test_untrusted_delivery_controller_rejected(self):
        with self.assertRaises(CustodyDenied):ProtectedSessionDelivery(authority=Mock(),sessions=self.sessions(),journal=self.delivery_journal,clock=lambda:self.now)
    def test_rotation_rejects_old_token_and_old_storage_acknowledgement(self):
        issuer,request,envelope,ack=self.sealed()
        self.acknowledge(issuer,request,envelope,ack)
        _,previous=issuer.sessions._load(self.subject['session_ref'])
        replacement=b'y'*32
        rotated=transition(state=previous,binding=previous.binding,policy=self.policy,token=self.native_token,
            now=self.now,action='rotate',replacement_token=replacement)
        self.save(rotated,previous)
        event,current=issuer.sessions._load(self.subject['session_ref'])
        self.assertEqual(current,rotated)
        with self.assertRaises(CustodyDenied):
            transition(state=current,binding=current.binding,policy=self.policy,token=self.native_token,
                now=self.now,action='validate')
        self.assertEqual(transition(state=current,binding=current.binding,policy=self.policy,token=replacement,
            now=self.now,action='validate'),current)
        with self.assertRaises(CustodyDenied):
            self.controller(issuer.sessions).require_acknowledged(subject=self.subject,session_event=event)
        with self.assertRaises(CustodyDenied):self.ack_request(issuer,request,envelope,ack)
        self.assertFalse(current.revoked)

    def rotate_delivery_session(self,issuer,token,replacement):
        _,previous=issuer.sessions._load(self.subject['session_ref'])
        successor=transition(state=previous,binding=previous.binding,policy=self.policy,token=token,
            now=self.now,action='rotate',replacement_token=replacement)
        self.save(successor,previous)
        return issuer.sessions._load(self.subject['session_ref'])[0]
    def test_initial_delivery_slot_remains_compatible(self):
        issuer,request,envelope,ack=self.sealed()
        controller=self.controller(issuer.sessions);event,_=issuer.sessions._load(self.subject['session_ref'])
        self.assertEqual(controller.current_slot(subject=self.subject,session_event=event),controller.slot(self.subject['session_ref']))
        self.acknowledge(issuer,request,envelope,ack)
        self.assertEqual(controller.current_slot(subject=self.subject,session_event=event),controller.slot(self.subject['session_ref']))
    def test_each_committed_rotation_uses_a_distinct_durable_slot(self):
        issuer,request,envelope,ack=self.sealed();self.acknowledge(issuer,request,envelope,ack)
        controller=self.controller(issuer.sessions);legacy=controller.slot(self.subject['session_ref'])
        second=self.rotate_delivery_session(issuer,self.native_token,b'y'*32)
        second_slot=controller.current_slot(subject=self.subject,session_event=second)
        self.assertEqual(second_slot,digest(dict(protocol='imortal-native-delivery-slot-v2',subject_digest=digest(self.subject),
            session_commit_digest=digest(second),session_revision=2)))
        self.assertNotEqual(second_slot,legacy)
        self.assertIsNone(self.delivery_journal.current(second_slot))
        self.assertEqual(second_slot,self.controller(issuer.sessions).current_slot(subject=self.subject,session_event=second))
        third=self.rotate_delivery_session(issuer,b'y'*32,b'z'*32)
        third_slot=controller.current_slot(subject=self.subject,session_event=third)
        self.assertEqual(len({legacy,second_slot,third_slot}),3)
        with self.assertRaises(CustodyDenied):controller.current_slot(subject=self.subject,session_event=second)
    def test_stale_forged_or_cross_subject_commit_cannot_select_a_slot(self):
        from copy import deepcopy
        issuer,request,envelope,ack=self.sealed();controller=self.controller(issuer.sessions)
        old,_=issuer.sessions._load(self.subject['session_ref'])
        event=self.rotate_delivery_session(issuer,self.native_token,b'y'*32)
        with self.assertRaises(CustodyDenied):controller.current_slot(subject=self.subject,session_event=old)
        changed=deepcopy(event);changed['revision']=1
        with self.assertRaises(CustodyDenied):controller.current_slot(subject=self.subject,session_event=changed)
        with self.assertRaises(CustodyDenied):controller.current_slot(subject={**self.subject,'device_ref':'9'*64},session_event=event)
    def test_initial_issuer_cannot_prepare_a_rotated_session_delivery(self):
        issuer,request,envelope,ack=self.sealed()
        self.rotate_delivery_session(issuer,self.native_token,b'y'*32)
        _,fresh,_=self.recipient(issuer)
        with self.assertRaisesRegex(CustodyDenied,'INITIAL_DELIVERY_REQUIRES_INITIAL_SESSION'):
            self.controller(issuer.sessions).seal_plan(request=fresh,intent_ref=secrets.token_hex(32))
    def test_old_ack_transplanted_into_new_slot_fails_root_binding(self):
        issuer,request,envelope,ack=self.sealed();self.acknowledge(issuer,request,envelope,ack)
        controller=self.controller(issuer.sessions)
        initial=self.delivery_journal.current(controller.slot(self.subject['session_ref']))
        event=self.rotate_delivery_session(issuer,self.native_token,b'y'*32)
        slot=controller.current_slot(subject=self.subject,session_event=event)
        # Anchoring a copied journal row cannot manufacture the independent root
        # receipt for that changed row/commit. Never accept its public metadata.
        transplanted={**initial,'request_id':slot,'session_commit_digest':digest(event)}
        self.delivery_journal._append(lambda rows:transplanted)
        with self.assertRaises(CustodyDenied):controller.require_acknowledged(subject=self.subject,session_event=event)
    def test_revoked_session_cannot_select_a_renewal_slot(self):
        issuer,request,envelope,ack=self.sealed();controller=self.controller(issuer.sessions)
        event=self.rotate_delivery_session(issuer,self.native_token,b'y'*32)
        _,state=issuer.sessions._load(self.subject['session_ref'])
        revoked=transition(state=state,binding=state.binding,policy=self.policy,token=b'y'*32,now=self.now,action='logout')
        self.save(revoked,state)
        current,_=issuer.sessions._load(self.subject['session_ref'])
        with self.assertRaises(CustodyDenied):controller.current_slot(subject=self.subject,session_event=current)

    def test_expired_session_cannot_select_a_renewal_slot(self):
        issuer,request,envelope,ack=self.sealed()
        event=self.rotate_delivery_session(issuer,self.native_token,b'y'*32)
        self.now+=20
        with self.assertRaises(CustodyDenied):self.controller(issuer.sessions).current_slot(subject=self.subject,session_event=event)
    def pending_rotation_fixture(self):
        # Test-only future-writer fixture: real software ECDH/encryption and
        # independent software root/checkpoint approvals. No production issuer.
        from imortal_custody.native_session_envelope import seal_session_token
        issuer,request,envelope,ack=self.sealed();self.acknowledge(issuer,request,envelope,ack)
        event=self.rotate_delivery_session(issuer,self.native_token,b'y'*32)
        _,request,proof=self.recipient(issuer)
        replacement=bytearray(b'y'*32)
        try:
            row=self.registry._load(self.original)
            envelope=seal_session_token(token=replacement,request=request,device_spki=base64.b64decode(row['public_key_spki']),
                device_signature=proof,authorize=lambda:True,clock=lambda:self.now)
            ack=base64.b64encode(hmac.digest(replacement,b'I-MORTAL:NATIVE-SESSION-STORED:V1\n'+digest(envelope).encode(),'sha256')).decode()
        finally:replacement[:]=b'\0'*32
        controller=self.controller(issuer.sessions)
        slot=controller.current_slot(subject=self.subject,session_event=event)
        plan=dict(protocol='synthetic-renewal-pending-fixture',session_commit_digest=digest(event),request_digest=digest(request))
        challenge,receipt=self.root(controller.authority,plan)
        operation=controller.authority.consume(challenge,receipt,resource_digest=digest(plan))
        pending=dict(request_id=slot,state='native-delivery-pending',operation_id=operation['request_id'],
            subject_digest=digest(self.subject),session_commit_digest=digest(event),request_digest=digest(request),
            envelope_digest=digest(envelope),expires_at=request['expires_at'],plan_digest=digest(plan),
            ack_verifier=controller._ack(ack))
        controller.authority.finish(operation,result_digest=digest(pending))
        self.delivery_journal._append(lambda rows:pending)
        return issuer,request,envelope,ack,event
    def test_versioned_ack_is_bound_to_current_rotation_and_survives_reopen(self):
        issuer,request,envelope,ack,event=self.pending_rotation_fixture()
        controller,args,receipts=self.ack_request(issuer,request,envelope,ack)
        plan=controller.ack_plan(**args)
        self.assertEqual(plan['protocol'],'imortal-native-delivery-ack-v2')
        self.assertEqual(plan['session_commit_digest'],digest(event));self.assertEqual(plan['session_revision'],2)
        result=controller.acknowledge(**args,**receipts)
        self.assertTrue(result['acknowledged']);self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact'])
        path=self.delivery_journal.path;self.delivery_journal.close()
        self.delivery_journal=AuthorizationJournal(path,stream='0'*64,anchor=self.anchor)
        controller=self.controller(issuer.sessions)
        self.assertEqual(controller.require_acknowledged(subject=self.subject,session_event=event),result['activation_ref'])
        self.rotate_delivery_session(issuer,b'y'*32,b'z'*32)
        with self.assertRaises(CustodyDenied):controller.require_acknowledged(subject=self.subject,session_event=event)
    def test_rotation_after_versioned_ack_plan_cannot_commit_old_ack(self):
        issuer,request,envelope,ack,event=self.pending_rotation_fixture()
        controller,args,receipts=self.ack_request(issuer,request,envelope,ack)
        self.rotate_delivery_session(issuer,b'y'*32,b'z'*32)
        with self.assertRaises(CustodyDenied):controller.acknowledge(**args,**receipts)

    def test_versioned_ack_cannot_use_a_downgraded_root_plan(self):
        issuer,request,envelope,ack,event=self.pending_rotation_fixture()
        controller=self.controller(issuer.sessions)
        args=dict(subject=self.subject,request_digest=digest(request),envelope_digest=digest(envelope),
            acknowledgement=ack,intent_ref=secrets.token_hex(32))
        downgraded=controller.ack_plan(**args)
        downgraded['protocol']='imortal-native-delivery-ack-v1'
        del downgraded['session_revision'];del downgraded['session_commit_digest']
        challenge,receipt=self.root(controller.authority,downgraded)
        with self.assertRaises(CustodyDenied):controller.acknowledge(**args,challenge=challenge,root_receipt=receipt)
        slot=controller.current_slot(subject=self.subject,session_event=event)
        self.assertEqual(self.delivery_journal.current(slot)['state'],'native-delivery-pending')

if __name__=='__main__':unittest.main()
