"""Synthetic root/key-enrollment fixtures; never provision a real TOTP secret."""
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import test_operation_boundary as fixture

from imortal_custody.checkpoint import b64
from imortal_custody.common import CustodyDenied, canonical, digest
from imortal_custody.factors import TotpFactorLifecycle
from imortal_custody.journal import AuthorizationJournal, GENESIS


class FactorLifecycleTests(unittest.TestCase):
    def setUp(self):
        fixture.OperationTests.setUp(self)
        self.anchor.enroll('7'*64,{'sequence':0,'head':GENESIS})
        self.factors=AuthorizationJournal(Path(self.tmp.name)/'factors',stream='7'*64,
                                          anchor=self.anchor,bootstrap=True)
        self.enrollments=Mock();self.enrollments.is_current.return_value=True
        self.confirmation=Mock();self.confirmation.verify.return_value=True
        self.service=TotpFactorLifecycle(journal=self.factors,authority=self.authority,
            enrollment_authority=self.enrollments,confirmation_verifier=self.confirmation,
            clock=lambda:self.now)
        self.intent=0
        self.factor=self.plan('enroll',1)['factor_ref']

    def tearDown(self):
        self.factors.close();fixture.OperationTests.tearDown(self)

    def plan(self,action,revision):
        self.intent+=1
        return self.service.describe(subject=self.subject,enrollment_ref='8'*64,
            action=action,revision=revision,intent_ref=digest({'test-intent':self.intent}))

    def issue(self,plan):
        c=self.authority.issue(subject=self.subject,operation='factor.'+plan['action'],
            resource_digest=digest(plan),workload_digest='2'*64,policy_revision=1,grant_revision=1)
        r=fixture.OperationTests.receipt(self,c)
        r['payload']['committed_at']=self.now;r['payload']['expires_at']=self.now+100
        r['signature']=b64(self.key.sign(canonical(r['payload'])))
        return c,r

    def apply(self,action,revision,code=None):
        p=self.plan(action,revision);c,r=self.issue(p)
        return self.service.apply(plan=p,challenge=c,root_receipt=r,code=code)

    def active(self): return self.service.is_active(self.subject,self.factor)

    def test_pending_confirmed_revoked_lifecycle_is_durable_and_scoped(self):
        self.assertEqual(self.apply('enroll',1)['status'],'pending')
        self.assertFalse(self.active())
        self.now+=1
        self.assertEqual(self.apply('confirm',2,'SYNTHETIC-CODE')['status'],'active')
        self.assertTrue(self.active())
        self.assertFalse(self.service.is_active({'account_ref':self.subject['account_ref'],
                                                'device_ref':self.subject['device_ref']},self.factor))
        for field in ('account_ref','device_ref'):
            other={**self.subject,field:'9'*64}
            self.assertFalse(self.service.is_active(other,self.factor))
        self.now+=1
        self.assertEqual(self.apply('revoke',3)['status'],'revoked')
        self.assertFalse(self.active())
        self.factors.close()
        self.factors=AuthorizationJournal(Path(self.tmp.name)/'factors',stream='7'*64,anchor=self.anchor)
        self.service.journal=self.factors
        self.assertFalse(self.active())

    def test_invalid_confirmation_never_activates(self):
        self.apply('enroll',1);self.confirmation.verify.return_value=False
        with self.assertRaises(CustodyDenied): self.apply('confirm',2,'WRONG')
        self.assertFalse(self.active())
        self.assertEqual(self.factors.current(self.factor)['status'],'pending')

    def test_expired_pending_factor_never_calls_mac_verifier(self):
        self.apply('enroll',1);self.now+=600
        with self.assertRaises(CustodyDenied): self.apply('confirm',2,'SYNTHETIC')
        self.confirmation.verify.assert_not_called()
        self.assertFalse(self.active())

    def test_expiry_during_confirmation_denies(self):
        self.apply('enroll',1)
        def slow(*_): self.now+=600;return True
        self.confirmation.verify.side_effect=slow
        with self.assertRaises(CustodyDenied): self.apply('confirm',2,'SYNTHETIC')
        self.assertFalse(self.active())

    def test_root_grant_and_enrollment_revocation_denied(self):
        self.current=False
        with self.assertRaises(CustodyDenied): self.apply('enroll',1)
        self.assertIsNone(self.factors.current(self.factor))
        self.current=True;self.enrollments.is_current.return_value=False
        with self.assertRaises(CustodyDenied): self.apply('enroll',1)
        self.assertIsNone(self.factors.current(self.factor))

    def test_code_recheck_revocation_does_not_publish_active_factor(self):
        self.apply('enroll',1)
        def revoked(*_): self.enrollments.is_current.return_value=False;return True
        self.confirmation.verify.side_effect=revoked
        with self.assertRaises(CustodyDenied): self.apply('confirm',2,'SYNTHETIC')
        self.assertFalse(self.active())

    def test_revision_reenrollment_and_old_root_request_rejected(self):
        p=self.plan('enroll',1);c,r=self.issue(p)
        self.service.apply(plan=p,challenge=c,root_receipt=r)
        with self.assertRaises(CustodyDenied): self.service.apply(plan=p,challenge=c,root_receipt=r)
        with self.assertRaises(CustodyDenied): self.apply('enroll',1)
        with self.assertRaises(CustodyDenied): self.apply('confirm',3,'SYNTHETIC')
        self.assertFalse(self.active())

    def test_scope_substitution_never_consumes_root_authority(self):
        p=self.plan('enroll',1);c,r=self.issue(p)
        p['device_ref']='9'*64
        with self.assertRaises(CustodyDenied): self.service.apply(plan=p,challenge=c,root_receipt=r)
        self.assertEqual(self.journal.current(c['request_id'])['state'],'issued')

    def test_incomplete_second_commit_cannot_enable_authentication(self):
        self.apply('enroll',1)
        with patch.object(self.authority,'finish',side_effect=RuntimeError('fixture interrupted commit')):
            with self.assertRaises(CustodyDenied): self.apply('confirm',2,'SYNTHETIC')
        self.assertEqual(self.factors.current(self.factor)['status'],'active')
        self.assertFalse(self.active()) # Metadata alone never grants login.

    def test_clock_rollback_and_current_key_revocation_disable_factor(self):
        self.apply('enroll',1);self.apply('confirm',2,'SYNTHETIC')
        self.assertTrue(self.active());self.now=999
        self.assertFalse(self.active());self.now=1000
        self.enrollments.is_current.return_value=False
        self.assertFalse(self.active())

    def test_journal_contains_no_code_seed_or_contact(self):
        self.apply('enroll',1);self.apply('confirm',2,'SYNTHETIC-CODE-NOT-STORED')
        rows=list(self.factors.db.execute('SELECT payload FROM events'))
        text=''.join(row[0] for row in rows)
        for forbidden in ('SYNTHETIC-CODE','secret','seed','email','otpauth','private_key'):
            self.assertNotIn(forbidden,text)


if __name__=='__main__': unittest.main()
