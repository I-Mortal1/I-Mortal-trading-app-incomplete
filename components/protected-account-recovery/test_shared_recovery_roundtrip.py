"""Issued/stored/consumed composition; external hardware and trust are synthetic."""
import copy
import unittest
from imortal_custody.common import CustodyDenied
from shared_recovery_authorization import ProtectedSharedRecoveryAuthorization
from test_shared_recovery_delivery import DeliveryTests
from test_shared_recovery_authorization import ref


class SharedRoundtripTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):DeliveryTests.setUpClass()

    def setUp(self):
        self.delivery=DeliveryTests();self.delivery.setUp();self.addCleanup(self.delivery.doCleanups)
        self.f=self.delivery.f;self.s=self.f.s
        self.ready=self.delivery.deliver()
        self.consumer=ProtectedSharedRecoveryAuthorization(**{
            **self.s.options,'issuer_spki':self.f.k.der,'issuer_fingerprint':self.f.pin,
            'read_grant':self.delivery.grants.read_grant})
        self.args={**self.s.args,'authorize':self.delivery.caller}

    def consume(self,**changes):return self.consumer.consume(**{**self.args,**changes})

    def test_roundtrip_is_bound_to_target_and_one_use(self):
        with self.assertRaises(CustodyDenied):self.consume(target_account_ref=ref('wrong-target'))
        result=self.consume()
        self.assertEqual(result['affected_account_ref'],self.s.target)
        self.assertEqual(result['helper_account_ref'],self.s.subject['account_ref'])
        self.assertFalse(result['session_issued']);self.assertFalse(result['can_transact'])
        with self.assertRaises(CustodyDenied):self.consume()

    def test_wrong_plan_cannot_consume_delivered_grant(self):
        with self.assertRaises(CustodyDenied):self.consume(plan_digest=ref('wrong-plan'))
        self.assertFalse(self.consume()['can_transact'])

    def test_storage_receipt_cannot_replace_signed_grant(self):
        original=self.consumer.read
        self.consumer.read=lambda **kw:copy.deepcopy(self.ready)
        with self.assertRaises(CustodyDenied):self.consume()
        self.consumer.read=original
        self.assertFalse(self.consume()['can_transact'])

    def test_relationship_revoked_after_storage_denies_consumption(self):
        self.s.rel['status']='revoked'
        with self.assertRaises(CustodyDenied):self.consume()
        self.assertIsNone(self.s.journal.current(self.consumer.slot('grant',self.s.args['evidence_ref'])))

    def test_helper_revoked_after_storage_denies_consumption(self):
        self.s.helper_allowed=False
        with self.assertRaises(CustodyDenied):self.consume()

    def test_lost_notice_after_burn_never_restores_grant(self):
        def unavailable(**kw):raise RuntimeError('SYNTHETIC_NOTICE_UNCERTAINTY')
        self.consumer=ProtectedSharedRecoveryAuthorization(**{
            **self.s.options,'issuer_spki':self.f.k.der,'issuer_fingerprint':self.f.pin,
            'read_grant':self.delivery.grants.read_grant,'queue_notifications':unavailable})
        with self.assertRaises(CustodyDenied):self.consume()
        self.assertIsNotNone(self.s.journal.current(self.consumer.slot('grant',self.s.args['evidence_ref'])))
        with self.assertRaises(CustodyDenied):self.consume()

    def test_stored_status_after_consumption_does_not_unlock_wallet(self):
        self.consume()
        status=self.delivery.delivery.status(evidence_ref=self.ready['evidence_ref'])
        self.assertTrue(status['operation_and_grant_stored'])
        self.assertFalse(status['session_issued']);self.assertFalse(status['can_transact'])
        with self.assertRaises(CustodyDenied):self.consume()


if __name__=='__main__':unittest.main()
