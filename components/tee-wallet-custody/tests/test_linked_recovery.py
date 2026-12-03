"""Linked-device proofs use synthetic keys and SNP/email fixtures only."""
import unittest
from test_account_devices import AccountDevicesTests
from imortal_custody.common import CustodyDenied

class LinkedRecoveryTests(AccountDevicesTests):
    def start(self):
        self.apply();self.apply('link',2,self.extra)
        del self.keys[self.original]
        self.subject['device_ref']=self.replacement
    def test_email_and_target_proof_without_linked_proof_are_denied(self):
        self.start();service,args=self.prepare('request-recovery',3,self.replacement)
        args.pop('linked_device_proof')
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.recovery.consume_authorization.assert_not_called()
    def test_unlinked_attested_device_cannot_approve(self):
        self.apply();self.subject['device_ref']=self.replacement
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',2,self.replacement)
        self.recovery.consume_authorization.assert_not_called()
    def test_wrong_key_cannot_approve_linked_fingerprint(self):
        self.start();service,args=self.prepare('request-recovery',3,self.replacement)
        args['linked_device_proof']['signature']=self.sign(self.keys[self.replacement],service.proof_message(args['plan'],args['challenge'],'recovery-linked'))
        with self.assertRaises(CustodyDenied):service.apply(**args)
    def test_revoked_linked_device_cannot_approve(self):
        self.apply();self.apply('link',2,self.extra);self.apply('revoke',3,self.extra)
        self.subject['device_ref']=self.replacement
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',4,self.replacement)
    def test_fresh_linked_proof_required_for_completion(self):
        self.start();service,args=self.prepare('request-recovery',3,self.replacement)
        stale=args['linked_device_proof'];service.apply(**args);self.now+=3600
        service,args=self.prepare('complete-recovery',4,self.replacement);args['linked_device_proof']=stale
        with self.assertRaises(CustodyDenied):service.apply(**args)
        result=self.apply('complete-recovery',4,self.replacement)
        self.assertTrue(result['wallet_recovery_required']);self.assertFalse(result['can_transact'])
    def test_revocation_during_email_provider_blocks_commit(self):
        self.start()
        def revoke(**kw):
            self.providers.platform_attestation.is_current.return_value=False
            return True
        self.recovery.consume_authorization.side_effect=revoke
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',3,self.replacement)
        self.assertEqual(self.members._current()[0],2)
    def test_target_cannot_self_approve(self):
        self.start();service,args=self.prepare('request-recovery',3,self.replacement)
        args['linked_device_proof']={'device_ref':self.replacement,'signature':args['target_signature']}
        with self.assertRaises(CustodyDenied):service.apply(**args)
    def test_actor_role_signature_cannot_replace_recovery_linked_role(self):
        self.start();service,args=self.prepare('request-recovery',3,self.replacement)
        args['linked_device_proof']['signature']=self.sign(self.keys[self.extra],service.proof_message(args['plan'],args['challenge'],'actor'))
        with self.assertRaises(CustodyDenied):service.apply(**args)
    def test_original_owner_cannot_substitute_for_separately_linked_device(self):
        self.apply();self.subject['device_ref']=self.replacement
        service,args=self.prepare('request-recovery',2,self.replacement)
        args['linked_device_proof']={'device_ref':self.original,'signature':self.sign(self.keys[self.original],service.proof_message(args['plan'],args['challenge'],'recovery-linked'))}
        with self.assertRaises(CustodyDenied):service.apply(**args)
    def test_completion_denies_missing_linked_proof(self):
        self.start();self.apply('request-recovery',3,self.replacement);self.now+=3600
        service,args=self.prepare('complete-recovery',4,self.replacement);args.pop('linked_device_proof')
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertEqual(self.recovery.consume_authorization.call_count,1)

    def test_linked_device_revoked_during_wait_cannot_complete(self):
        self.apply();self.apply('link',2,self.extra)
        self.subject['device_ref']=self.replacement
        self.apply('request-recovery',3,self.replacement)
        self.subject['device_ref']=self.original;self.apply('revoke',4,self.extra)
        self.subject['device_ref']=self.replacement;self.now+=3600
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',5,self.replacement)
        self.assertIsNone(self.login_evidence())
        self.assertEqual(self.recovery.consume_authorization.call_count,1)
    def test_membership_revocation_during_email_provider_blocks_parent_commit(self):
        self.apply();self.apply('link',2,self.extra);self.subject['device_ref']=self.replacement
        def revoke(**kw):
            self.subject['device_ref']=self.original
            try:self.apply('revoke',3,self.extra)
            finally:self.subject['device_ref']=self.replacement
            return True
        self.recovery.consume_authorization.side_effect=revoke
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',3,self.replacement)
        self.assertEqual(self.members._current()[0],3)
        self.assertIsNone(self.service()._load(self.subject['account_ref'])[1]['pending'])
    def test_legacy_policy_digest_cannot_authorize_recovery(self):
        from imortal_custody.common import digest
        self.start();service,args=self.prepare('request-recovery',3,self.replacement)
        args['plan']['policy_digest']=digest({'protocol':'imortal-account-recovery-policy-v1','delay_seconds':3600,'window_seconds':3600})
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.recovery.consume_authorization.assert_not_called()


def load_tests(loader,tests,pattern):
    return unittest.TestSuite(LinkedRecoveryTests(n) for n in LinkedRecoveryTests.__dict__ if n.startswith('test_'))
