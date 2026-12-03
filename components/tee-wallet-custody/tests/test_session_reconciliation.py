"""Real software crypto/durable journals; SNP, MFA and device roots are fixtures."""
import secrets
import unittest
from unittest.mock import patch
import test_session_renewal as renewal_fixture
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.session_reconciliation import ProtectedRenewalReconciliation
from imortal_custody.session_validation import ProtectedSessionValidation
from imortal_custody.session_policy import transition


class Tests(unittest.TestCase):
    setUpClass=renewal_fixture.Tests.__dict__['setUpClass']

    def setUp(self):
        renewal_fixture.Tests.setUp(self)
        self.reconciliations=[]

    def tearDown(self):
        for value in self.reconciliations:value.close()
        renewal_fixture.Tests.tearDown(self)

    def committed(self):
        issuer,renewal=self.begin()
        _,_,ack,secret=self.deliver(renewal,issuer)
        self.native_ack(renewal,ack);self.commit_renewal(renewal)
        return issuer,renewal,secret

    def recoverer(self, renewal, secret, *, ref=None):
        sessions=self.sessions()
        delivery=self.controller(sessions)
        validation=ProtectedSessionValidation(authority=self.make_gate(),sessions=sessions,members=self.service(),password=self.password,
            inputs=self.inputs,policy=self.policy,mfa=self.mfa,clock=lambda:self.now)
        value=ProtectedRenewalReconciliation(validation=validation,delivery=delivery,journal=self.renewal_journal)
        self.reconciliations.append(value)
        intent=validation.stage(subject=self.subject,token=secret)
        owned=validation.inputs._entries[intent]['payload']['token']
        plan=validation.describe(subject=self.subject,registration_ref='7'*64,session_revision=2,
            intent_ref=intent,policy_digest=self.policy.fingerprint)
        challenge,receipt=self.root(validation.authority,plan,'record.read')
        value.prepare(plan=plan,challenge=challenge,root_receipt=receipt,renewal_ref=ref or renewal._acknowledged['request_id'])
        self.assertEqual(owned,b'\0'*32)
        return value

    def reconcile(self, value):
        plan=value.describe(intent_ref=secrets.token_hex(32))
        challenge,receipt=self.root(value.delivery.authority,plan,'record.read' if plan['action']=='read-existing' else 'record.write')
        return value.reconcile(plan=plan,challenge=challenge,root_receipt=receipt)

    def test_restart_recovers_only_publication_then_read_recovers_lost_response(self):
        issuer,renewal,secret=self.committed()
        before=issuer.sessions._load(self.subject['session_ref']);ref=renewal._acknowledged['request_id']
        renewal.close()
        # Actual close/reopen of the two independently anchored durable stores.
        for name in ('renewal_journal','delivery_journal'):
            previous=getattr(self,name);path,stream=previous.path,previous.stream;previous.close()
            setattr(self,name,AuthorizationJournal(path,stream=stream,anchor=self.anchor))
        value=self.recoverer(renewal,secret,ref=ref)
        self.assertEqual(value.describe(intent_ref=secrets.token_hex(32))['action'],'publish-missing')
        result=self.reconcile(value)
        self.assertTrue(result['native_activation_available']);self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact'])
        self.assertEqual(issuer.sessions._load(self.subject['session_ref']),before)
        self.assertEqual(value.delivery.require_acknowledged(subject=self.subject,session_event=before[0]),result['activation_ref'])
        sequence=self.delivery_journal._current()[0]
        recovered=self.reconcile(self.recoverer(renewal,secret,ref=ref))
        self.assertEqual(recovered,result);self.assertEqual(self.delivery_journal._current()[0],sequence)
        self.assertNotIn(secret, self.delivery_journal.path.read_bytes())
        self.assertNotIn(secret.hex(),repr(value));self.assertNotIn('token',str(result))
        with self.assertRaises(CustodyDenied):self.reconcile(value)

    def test_old_token_cannot_recover_even_with_exact_public_refs(self):
        _,renewal,_=self.committed()
        with self.assertRaises(CustodyDenied):self.recoverer(renewal,self.native_token)

    def test_unacknowledged_candidate_cannot_be_published_by_independent_rotation(self):
        issuer,renewal=self.begin();_,_,_,secret=self.deliver(renewal,issuer)
        # Even a separately root-approved session write is not native ACK proof.
        self.save(renewal._next,renewal._state)
        with self.assertRaises(CustodyDenied):self.recoverer(renewal,secret,ref=renewal._pending['request_id'])
        self.assertIsNone(self.delivery_journal.current(renewal.delivery.current_slot(subject=self.subject,
            session_event=issuer.sessions._load(self.subject['session_ref'])[0])))

    def test_foreign_ref_and_missing_root_completion_cannot_publish(self):
        _,renewal,secret=self.committed()
        with self.assertRaises(CustodyDenied):self.recoverer(renewal,secret,ref='f'*64)
        root_journal=renewal.authority.journal;original=root_journal.current;operation=renewal._acknowledged['operation_id']
        def broken(ref):
            row=original(ref)
            return {**row,'signature_digest':'0'*64} if ref==operation else row
        with patch.object(root_journal,'current',side_effect=broken):
            with self.assertRaises(CustodyDenied):self.recoverer(renewal,secret)

    def test_expiry_or_factor_change_does_not_extend_or_publish(self):
        issuer,renewal,secret=self.committed();value=self.recoverer(renewal,secret)
        before=issuer.sessions._load(self.subject['session_ref'])
        self.mfa.is_current_session.return_value=False
        with self.assertRaises(CustodyDenied):self.reconcile(value)
        self.mfa.is_current_session.return_value=True
        self.now=renewal._acknowledged['expires_at']
        with self.assertRaises(CustodyDenied):self.recoverer(renewal,secret)
        self.assertEqual(issuer.sessions._load(self.subject['session_ref']),before)

    def test_concurrent_publication_invalidates_stale_plan_without_overwrite(self):
        _,renewal,secret=self.committed();first=self.recoverer(renewal,secret)
        plan=first.describe(intent_ref=secrets.token_hex(32));challenge,receipt=self.root(first.delivery.authority,plan)
        winner=self.reconcile(self.recoverer(renewal,secret));sequence=self.delivery_journal._current()[0]
        with self.assertRaises(CustodyDenied):first.reconcile(plan=plan,challenge=challenge,root_receipt=receipt)
        self.assertEqual(self.delivery_journal._current()[0],sequence)
        self.assertEqual(winner,self.reconcile(self.recoverer(renewal,secret)))

    def test_response_loss_after_durable_publication_requires_fresh_request(self):
        _,renewal,secret=self.committed();value=self.recoverer(renewal,secret)
        original=self.delivery_journal._append
        def lost(make):original(make);raise CustodyDenied('private provider detail')
        with patch.object(self.delivery_journal,'_append',side_effect=lost):
            with self.assertRaises(CustodyDenied) as error:self.reconcile(value)
            self.assertNotIn('private provider detail',str(error.exception))
        with self.assertRaises(CustodyDenied):self.reconcile(value)
        self.assertTrue(self.reconcile(self.recoverer(renewal,secret))['native_activation_available'])

    def test_partial_delivery_slot_is_never_reset(self):
        _,renewal,secret=self.committed();value=self.recoverer(renewal,secret)
        slot=value.delivery.current_slot(subject=self.subject,session_event=value._event)
        partial=dict(request_id=slot,state='native-delivery-preparing')
        self.delivery_journal._append(lambda rows:partial)
        with self.assertRaises(CustodyDenied):self.reconcile(value)
        self.assertEqual(self.delivery_journal.current(slot),partial)

    def test_newer_session_rotation_cannot_be_overwritten_or_activated(self):
        issuer,renewal,secret=self.committed();value=self.recoverer(renewal,secret)
        _,state=issuer.sessions._load(self.subject['session_ref'])
        changed=transition(state=state,binding=state.binding,policy=self.policy,token=secret,
            now=self.now,action='rotate',replacement_token=b'y'*32)
        self.save(changed,state);sequence=self.delivery_journal._current()[0]
        with self.assertRaises(CustodyDenied):self.reconcile(value)
        self.assertEqual(issuer.sessions._load(self.subject['session_ref'])[1],changed)
        self.assertEqual(self.delivery_journal._current()[0],sequence)

    def test_wrong_root_operation_or_changed_plan_cannot_publish(self):
        _,renewal,secret=self.committed();value=self.recoverer(renewal,secret)
        before=self.delivery_journal._current()[0]
        plan=value.describe(intent_ref=secrets.token_hex(32))
        changed={**plan,'session_commit_digest':'0'*64}
        challenge,receipt=self.root(value.delivery.authority,changed)
        with self.assertRaises(CustodyDenied):value.reconcile(plan=changed,challenge=challenge,root_receipt=receipt)
        value=self.recoverer(renewal,secret);plan=value.describe(intent_ref=secrets.token_hex(32))
        challenge,receipt=self.root(value.delivery.authority,plan,'record.read')
        with self.assertRaises(CustodyDenied):value.reconcile(plan=plan,challenge=challenge,root_receipt=receipt)
        self.assertEqual(self.delivery_journal._current()[0],before)

    def test_channel_revocation_after_root_completion_cannot_publish(self):
        _,renewal,secret=self.committed();value=self.recoverer(renewal,secret)
        before=self.delivery_journal._current()[0]
        original=value.delivery.authority.finish
        def revoke(*args,**kwargs):
            result=original(*args,**kwargs)
            self.channel.current_spki_digest.return_value='0'*64
            return result
        with patch.object(value.delivery.authority,'finish',side_effect=revoke):
            with self.assertRaises(CustodyDenied):self.reconcile(value)
        self.assertEqual(self.delivery_journal._current()[0],before)

    def test_anchoring_uncertainty_is_not_repaired_or_retried(self):
        _,renewal,secret=self.committed();value=self.recoverer(renewal,secret)
        original=self.anchor.compare_and_swap
        def deny(stream,*args):
            return False if stream==self.delivery_journal.stream else original(stream,*args)
        with patch.object(self.anchor,'compare_and_swap',side_effect=deny):
            with self.assertRaises(CustodyDenied):self.reconcile(value)
        with self.assertRaises(CustodyDenied):self.delivery_journal._current()
        with self.assertRaises(CustodyDenied):self.reconcile(self.recoverer(renewal,secret))

    def test_invalid_composition_and_closed_request_fail_before_publication(self):
        _,renewal,secret=self.committed();value=self.recoverer(renewal,secret)
        with self.assertRaises(CustodyDenied):ProtectedRenewalReconciliation(validation=renewal.validation,
            delivery=renewal.delivery,journal=self.renewal_journal)
        value.close()
        with self.assertRaises(CustodyDenied):self.reconcile(value)


# Reuse fixture methods, never inherited test cases or a production fake issuer.
for _name in ('collect','make_gate','enroll','root','service','prepare','apply','login_evidence','session_binding','sessions','save',
              'stage','perform','lifecycle','email','issuer','factors','admit','persist','recipient','ready','controller',
              'sealed','ack_request','acknowledge','begin','begin_for','deliver','native_ack','commit_renewal','publish_renewal'):
    setattr(Tests,_name,getattr(renewal_fixture.Tests,_name))
Tests.sign=staticmethod(renewal_fixture.Tests.sign)
