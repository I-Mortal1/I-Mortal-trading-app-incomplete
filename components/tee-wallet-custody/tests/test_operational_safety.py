"""Real anchored state/signature math; explicit software root/vendor/HSM fixtures."""
from pathlib import Path
import unittest
from unittest.mock import Mock,patch
import test_operation_boundary as root_fixture
import test_custody as custody_fixture
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.checkpoint import b64
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.operational_safety import OperationalSafetyState


class SafetyTests(unittest.TestCase):
    def setUp(self):
        root_fixture.OperationTests.setUp(self)
        self.anchor.enroll('7'*64,{'sequence':0,'head':GENESIS})
        self.state=AuthorizationJournal(Path(self.tmp.name)/'safety',stream='7'*64,anchor=self.anchor,bootstrap=True)
        self.incidents=Mock();self.incidents.is_clear.return_value=True
        self.safety=OperationalSafetyState(journal=self.state,authority=self.authority,
            incident_authority=self.incidents,policy_digest='a'*64,clock=lambda:self.now)
        self.intent=0
    def tearDown(self):self.state.close();root_fixture.OperationTests.tearDown(self)
    def control(self,action,revision):
        self.intent+=1
        p=self.safety.describe(subject=self.subject,action=action,revision=revision,
                              reason='user-request',intent_ref=digest({'fixture':self.intent}))
        c=self.authority.issue(subject=self.subject,operation='safety.'+action,resource_digest=digest(p),
                               workload_digest='2'*64,policy_revision=1,grant_revision=1)
        r=root_fixture.OperationTests.receipt(self,c)
        r['payload']['committed_at']=self.now;r['payload']['expires_at']=self.now+100
        r['signature']=b64(self.key.sign(root_fixture.canonical(r['payload'])))
        return p,c,r
    def apply(self,action,revision):
        p,c,r=self.control(action,revision)
        return self.safety.apply(plan=p,challenge=c,root_receipt=r)
    def acquire(self):return self.safety.acquire(self.subject,policy_digest='a'*64,request_id='8'*64)
    def test_default_state_and_missing_incident_authority_deny(self):
        with self.assertRaises(CustodyDenied):self.acquire()
        self.apply('resume',1);self.safety.incidents=None
        with self.assertRaises(CustodyDenied):self.acquire()
    def test_pause_resume_changes_epoch_and_old_inflight_lease_stays_invalid(self):
        self.apply('resume',1);lease=self.acquire();self.assertTrue(self.safety.revalidate(lease))
        self.apply('pause',2)
        with self.assertRaises(CustodyDenied):self.acquire()
        self.apply('resume',3)
        with self.assertRaises(CustodyDenied):self.safety.revalidate(lease)
        self.assertTrue(self.safety.revalidate(self.acquire()))
    def test_incident_halt_blocks_resume_and_does_not_block_pause(self):
        self.apply('resume',1);self.incidents.is_clear.return_value=False
        with self.assertRaises(CustodyDenied):self.acquire()
        self.assertTrue(self.apply('pause',2)['paused'])
        with self.assertRaises(CustodyDenied):self.apply('resume',3)
    def test_control_requires_current_root_and_exact_revision(self):
        self.current=False
        with self.assertRaises(CustodyDenied):self.apply('resume',1)
        self.current=True;self.apply('resume',1)
        with self.assertRaises(CustodyDenied):self.apply('pause',1)
        with self.assertRaises(CustodyDenied):self.apply('pause',3)
        self.assertTrue(self.safety.revalidate(self.acquire()))
    def test_wrong_account_policy_and_fabricated_or_foreign_lease_deny(self):
        self.apply('resume',1)
        with self.assertRaises(CustodyDenied):self.safety.acquire({**self.subject,'account_ref':'9'*64},policy_digest='a'*64,request_id='8'*64)
        with self.assertRaises(CustodyDenied):self.safety.acquire(self.subject,policy_digest='b'*64,request_id='8'*64)
        with self.assertRaises(CustodyDenied):self.safety.revalidate({'revision':1})
        other=OperationalSafetyState(journal=self.state,authority=self.authority,incident_authority=self.incidents,
                                     policy_digest='a'*64,clock=lambda:self.now)
        with self.assertRaises(CustodyDenied):other.revalidate(self.acquire())
    def test_incomplete_dual_commit_cannot_enable_signing(self):
        with patch.object(self.authority,'finish',side_effect=TimeoutError()):
            with self.assertRaises(CustodyDenied):self.apply('resume',1)
        with self.assertRaises(CustodyDenied):self.acquire()
    def test_rollback_of_state_journal_is_detected(self):
        self.apply('resume',1);self.state.db.execute('DELETE FROM events')
        with self.assertRaises(CustodyDenied):self.acquire()
    def test_time_rollback_and_invalid_clocks_deny(self):
        self.apply('resume',1);lease=self.acquire();self.now=999
        with self.assertRaises(CustodyDenied):self.safety.revalidate(lease)
        self.now=float('nan')
        with self.assertRaises(CustodyDenied):self.acquire()
    def test_control_input_is_snapshotted_and_scope_substitution_denied(self):
        p,c,r=self.control('resume',1);p['account_ref']='9'*64
        with self.assertRaises(CustodyDenied):self.safety.apply(plan=p,challenge=c,root_receipt=r)
        self.assertEqual(self.journal.current(c['request_id'])['state'],'issued')


class CustodySafetyTests(unittest.TestCase):
    def setUp(self):
        self.root=SafetyTests();self.root.setUp()
        self.custody=custody_fixture.ServiceTests();self.custody.setUp()
        self.root.subject=self.custody.request['context'].copy()
        self.custody.s.safety=self.root.safety
    def tearDown(self):self.custody.tearDown();self.root.tearDown()
    def sign(self):
        c=self.custody;b,t,r=c.prepared()
        return c.s.sign(b['request_id'],c.request,attestation_token=t,root_receipt=r)
    def test_missing_safety_authority_burns_operation_without_hsm_use(self):
        self.custody.s.safety=None
        with self.assertRaises(CustodyDenied):self.sign()
        self.assertEqual(self.custody.key.called,0)
    def test_uninitialized_account_never_contacts_hsm(self):
        with self.assertRaises(CustodyDenied):self.sign()
        self.assertEqual(self.custody.key.called,0)
    def test_paused_account_never_contacts_hsm(self):
        self.root.apply('pause',1)
        with self.assertRaises(CustodyDenied):self.sign()
        self.assertEqual(self.custody.key.called,0)
    def test_active_anchored_safety_allows_original_custody_checks(self):
        self.root.apply('resume',1);result=self.sign()
        self.assertFalse(result['can_broadcast']);self.assertEqual(self.custody.key.called,1)
    def test_pause_and_resume_during_hsm_call_withholds_signature(self):
        self.root.apply('resume',1);original=self.custody.key.sign
        def changed(*a,**k):
            self.root.apply('pause',2);self.root.apply('resume',3)
            return original(*a,**k)
        self.custody.key.sign=changed
        with self.assertRaises(CustodyDenied):self.sign()
        self.assertEqual(self.custody.key.called,1)
    def test_incident_after_hsm_does_not_release_signature(self):
        self.root.apply('resume',1);original=self.custody.key.sign
        def halted(*a,**k):
            self.root.incidents.is_clear.return_value=False
            return original(*a,**k)
        self.custody.key.sign=halted
        with self.assertRaises(CustodyDenied):self.sign()
    def test_permit_expiry_during_root_lookup_denies_before_hsm(self):
        self.root.apply('resume',1);self.custody.request['permit']['deadline']=1005
        self.custody.root.is_current=lambda *_:(setattr(self.custody,'now',1006) or True)
        with self.assertRaises(CustodyDenied):self.sign()
        self.assertEqual(self.custody.key.called,0)
    def test_pause_after_signature_journal_commit_still_withholds_output(self):
        self.root.apply('resume',1);original=self.custody.j.finish
        def paused(*a,**k):
            result=original(*a,**k)
            if k.get('signature_digest') is not None:self.root.apply('pause',2)
            return result
        self.custody.j.finish=paused
        with self.assertRaises(CustodyDenied):self.sign()
        self.assertEqual(self.custody.key.called,1)
    def test_custody_clock_rollback_after_hsm_withholds_output(self):
        self.root.apply('resume',1);original=self.custody.key.sign
        def backwards(*a,**k):
            self.custody.now=999
            return original(*a,**k)
        self.custody.key.sign=backwards
        with self.assertRaises(CustodyDenied):self.sign()
