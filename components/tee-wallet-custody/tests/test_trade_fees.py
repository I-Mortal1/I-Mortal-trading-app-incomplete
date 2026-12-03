"""Software record key/anchor fixtures only. No signing or funded operations."""
import copy
import shutil
import unittest
from imortal_custody.trade_fees import TradeFeeJournal
from imortal_custody.private_records import RecordScope
from imortal_custody.common import CustodyDenied
import test_anchored_records as fixture

class TradeFeeTests(unittest.TestCase):
    def setUp(self):
        fixture.AnchoredRecordTests.setUp(self)
        self.journal.close()
        self.scope=RecordScope(self.scope.tenant_ref,self.scope.record_ref,self.scope.key_ref,1,'transaction')
        self.journal=TradeFeeJournal(self.root/'records',stream='a'*64,anchor=self.anchor,codec=self.codec,record_scope=self.scope)
        self.plan={k:c*64 for k,c in [('wallet_ref','1'),('venue_ref','2'),('source_account_ref','3'),('order_ref','4'),('receipt_digest','5'),('policy_digest','6'),('execution_plan_digest','7'),('agent_grant_ref','a'),('agent_execution_digest','b')]}
        self.plan.update(gas_units='1234',provider_units='111')
    def tearDown(self):fixture.AnchoredRecordTests.tearDown(self)
    def test_reservation_and_all_terminal_states_deny_repeat_collection(self):
        slot=self.journal.reserve_fee(self.plan,now=1000)
        for expected,target in [('reserved','signing'),('signing','signed'),('signed','submitted'),('submitted','confirmed')]:
            self.journal.transition_fee(slot,expected,target,now=1001,transaction_ref='8'*64 if target=='signed' else None)
            with self.assertRaises(CustodyDenied):self.journal.reserve_fee(self.plan,now=1002)
        self.assertEqual(self.journal.fee_status(slot)['stage'],'confirmed')
    def test_unknown_outcomes_do_not_retry_even_after_restart(self):
        slot=self.journal.reserve_fee(self.plan,now=1000);self.journal.transition_fee(slot,'reserved','signing',now=1001);self.journal.transition_fee(slot,'signing','uncertain',now=1002)
        self.journal.close();self.journal=TradeFeeJournal(self.root/'records',stream='a'*64,anchor=self.anchor,codec=self.codec,record_scope=self.scope)
        with self.assertRaises(CustodyDenied):self.journal.reserve_fee(self.plan,now=1003)
        with self.assertRaises(CustodyDenied):self.journal.transition_fee(slot,'uncertain','signing',now=1003)
    def test_new_quote_policy_and_receipt_cannot_reset_order_slot(self):
        self.journal.reserve_fee(self.plan,now=1000)
        for patch in [{'wallet_ref':'9'*64},{'agent_grant_ref':'c'*64},{'agent_execution_digest':'d'*64},{'gas_units':'1'},{'receipt_digest':'a'*64},{'policy_digest':'b'*64},{'execution_plan_digest':'c'*64}]:
            with self.assertRaises(CustodyDenied):self.journal.reserve_fee({**self.plan,**patch},now=1001)
    def test_wrong_states_changed_transaction_and_clock_rollback_deny(self):
        slot=self.journal.reserve_fee(self.plan,now=1000)
        with self.assertRaises(CustodyDenied):self.journal.transition_fee(slot,'reserved','signed',now=1001,transaction_ref='8'*64)
        with self.assertRaises(CustodyDenied):self.journal.transition_fee(slot,'reserved','signing',now=999)
        self.journal.transition_fee(slot,'reserved','signing',now=1001);self.journal.transition_fee(slot,'signing','signed',now=1002,transaction_ref='8'*64)
        with self.assertRaises(CustodyDenied):self.journal.transition_fee(slot,'signed','submitted',now=1003,transaction_ref='9'*64)
    def test_cap_invalid_amount_and_missing_record_authority_deny(self):
        for patch in [{'agent_grant_ref':'0'*64},{'agent_execution_digest':'0'*64},{'agent_grant_ref':'not-a-reference'},{'agent_execution_digest':None},{'gas_units':'50000'},{'gas_units':'-1'},{'provider_units':'0.1'},{'extra':True}]:
            with self.assertRaises(CustodyDenied):self.journal.reserve_fee({**self.plan,**patch},now=1000)
        legacy={k:v for k,v in self.plan.items() if k not in ('agent_grant_ref','agent_execution_digest')}
        with self.assertRaises(CustodyDenied):self.journal.reserve_fee(legacy,now=1000)
        self.allowed=False
        with self.assertRaises(CustodyDenied):self.journal.reserve_fee(self.plan,now=1000)
    def test_fee_details_are_ciphertext_in_database_and_wal(self):
        self.journal.reserve_fee(self.plan,now=1000)
        for p in self.root.glob('records*'):
            for raw in (b'gas_units',b'provider_units',b'wallet_ref'):
                self.assertNotIn(raw,p.read_bytes())
    def test_rollback_and_uncertain_independent_checkpoint_block(self):
        self.journal.db.execute('PRAGMA wal_checkpoint(TRUNCATE)');shutil.copyfile(self.root/'records',self.root/'snapshot')
        self.journal.reserve_fee(self.plan,now=1000);self.journal.close();shutil.copyfile(self.root/'snapshot',self.root/'records')
        with self.assertRaises(CustodyDenied):TradeFeeJournal(self.root/'records',stream='a'*64,anchor=self.anchor,codec=self.codec,record_scope=self.scope)
    def test_failed_collection_still_cannot_create_a_second_attempt(self):
        slot=self.journal.reserve_fee(self.plan,now=1000)
        for a,b in [('reserved','signing'),('signing','signed'),('signed','submitted'),('submitted','failed')]:self.journal.transition_fee(slot,a,b,now=1001,transaction_ref='8'*64 if b=='signed' else None)
        with self.assertRaises(CustodyDenied):self.journal.reserve_fee(self.plan,now=1002)
