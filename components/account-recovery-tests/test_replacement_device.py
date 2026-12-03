"""Replacement-device server scenarios; synthetic SNP/native/email providers."""
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'components/tee-wallet-custody/tests'),str(ROOT/'components/tee-wallet-custody')]
import test_account_devices as base
from imortal_custody.common import CustodyDenied


class ReplacementDevice(base.AccountDevicesTests):
    def lose_original(self, linked=True):
        self.apply()
        if linked:self.apply('link',2,self.extra)
        old_binding=self.session_binding()
        del self.keys[self.original]
        self.subject['device_ref']=self.replacement
        return old_binding

    def test_new_device_recovers_account_without_original_private_key(self):
        old_binding=self.lose_original()
        service,args=self.prepare('request-recovery',3,self.replacement)
        self.assertNotIn('actor_signature',args)
        service.apply(**args)
        self.assertIsNone(self.login_evidence())
        self.now+=3600
        service,args=self.prepare('complete-recovery',4,self.replacement)
        self.assertNotIn('actor_signature',args)
        result=service.apply(**args)
        self.assertEqual(self.recovery.consume_authorization.call_count,2)
        calls=self.recovery.consume_authorization.call_args_list
        self.assertNotEqual(calls[0].kwargs['evidence_ref'],calls[1].kwargs['evidence_ref'])
        self.assertNotEqual(calls[0].kwargs['plan_digest'],calls[1].kwargs['plan_digest'])
        self.assertTrue(self.login_evidence())
        self.assertTrue(result['wallet_recovery_required'])
        self.assertFalse(result['wallet_owner_changed'])
        self.assertFalse(result['can_transact'])
        self.assertFalse(result['session_issued'])
        self.assertFalse(result['private_key_uploaded'])
        with self.assertRaises(CustodyDenied):
            self.service().verify_session_membership(binding=old_binding,registration_ref='7'*64,authorize=lambda:None)
        self.subject['device_ref']=self.original
        self.assertIsNone(self.login_evidence())

    def test_completion_requires_fresh_registered_email_authorization(self):
        self.lose_original();self.apply('request-recovery',3,self.replacement)
        self.now+=3600
        self.recovery.consume_authorization.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('complete-recovery',4,self.replacement)
        self.assertIsNone(self.login_evidence())
        self.assertEqual(self.members._current()[0],3)

    def test_email_cannot_substitute_for_replacement_key_possession(self):
        self.lose_original();self.apply('request-recovery',3,self.replacement)
        self.now+=3600
        service,args=self.prepare('complete-recovery',4,self.replacement)
        args['target_signature']=self.sign(self.keys[self.extra],service.proof_message(args['plan'],args['challenge'],'target'))
        with self.assertRaises(CustodyDenied):service.apply(**args)
        self.assertEqual(self.recovery.consume_authorization.call_count,1)
        self.assertIsNone(self.login_evidence())

    def test_unverified_replacement_hardware_does_not_receive_account_access(self):
        self.lose_original()
        self.providers.platform_attestation.is_current.return_value=False
        with self.assertRaises(CustodyDenied):self.apply('request-recovery',3,self.replacement)
        self.assertEqual(self.members._current()[0],2)
        self.recovery.consume_authorization.assert_not_called()

    def test_previously_linked_device_signs_in_without_original_key(self):
        self.lose_original(linked=True)
        self.subject['device_ref']=self.extra
        service,args=self.login_request(2)
        result=service.prove_login(**args)
        self.assertTrue(result['device_possession_verified'])
        self.assertFalse(result['can_transact'])
        self.assertFalse(result['session_issued'])
        self.assertNotIn(self.original,self.keys)


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(ReplacementDevice(name) for name in (
        'test_new_device_recovers_account_without_original_private_key',
        'test_completion_requires_fresh_registered_email_authorization',
        'test_email_cannot_substitute_for_replacement_key_possession',
        'test_unverified_replacement_hardware_does_not_receive_account_access',
        'test_previously_linked_device_signs_in_without_original_key'))
