"""I_Mortal public reservation state tests; in-memory fixture is not durability."""
from copy import deepcopy
import json
import threading
import traceback
import unittest

from imortal_custody.common import CustodyDenied
from imortal_custody.treasury_jit_reservations import TreasuryJitReservationLedger


class FixtureJournal:
    def __init__(self): self.now = 1001; self.state = {}; self.lock = threading.Lock(); self.uncertain = False
    def _append(self, make):
        with self.lock:
            event = make(deepcopy(self.state))
            self.state[event['request_id']] = deepcopy(event)
            if self.uncertain: raise CustodyDenied('JOURNAL_COMMIT_UNCERTAIN')
            return event
    def _current(self):
        with self.lock: return len(self.state), 'a'*64, deepcopy(self.state)


class Tests(unittest.TestCase):
    def test_concurrent_rebound_scopes_have_only_one_nonce_reservation(self):
        journal=FixtureJournal();barrier=threading.Barrier(12);outcomes=[];lock=threading.Lock()
        def attempt(index):
            value=self.sample();value['role']='agent_trade' if index%2 else 'manual_wallet'
            value['device']='device-'+str(index);value['session']='session-'+str(index)
            ledger=TreasuryJitReservationLedger(journal=journal,clock=lambda:1001)
            try:
                barrier.wait(timeout=5)
                ledger.reserve(json.dumps(value).encode('ascii'));outcome='reserved'
            except CustodyDenied:outcome='denied'
            except Exception:outcome='unexpected'
            with lock:outcomes.append(outcome)
        threads=[threading.Thread(target=attempt,args=(i,)) for i in range(12)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(timeout=6);self.assertFalse(thread.is_alive())
        self.assertEqual(outcomes.count('reserved'),1)
        self.assertEqual(outcomes.count('denied'),11)
        self.assertNotIn('unexpected',outcomes);self.assertEqual(len(journal.state),1)
    def test_failed_readback_cannot_be_retried_under_other_role_or_device(self):
        journal=FixtureJournal();current=journal._current
        def unavailable():raise CustodyDenied('PUBLIC_ANCHOR_FIXTURE_UNAVAILABLE')
        journal._current=unavailable
        with self.assertRaises(CustodyDenied):self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001))
        self.assertEqual(len(journal.state),1);journal._current=current
        for field,value in (('role','agent_trade'),('device','device-other'),('session','session-other'),('authority_epoch',8)):
            intent=self.sample();intent[field]=value
            with self.subTest(field=field),self.assertRaises(CustodyDenied):
                self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001),intent)
        fresh=self.sample();fresh['nonce']='b'*64
        self.assertIsNone(self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001),fresh))
        self.assertEqual(len(journal.state),2)
    def interleaved_reservation(self,before_append):
        journal=FixtureJournal();append=journal._append;injected=[]
        second=self.sample();second['nonce']='a'*64
        def interleave(make):
            if injected:return append(make)
            injected.append(1)
            if not before_append:event=append(make)
            journal.now=1002
            other=TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now)
            self.assertIsNone(other.reserve(json.dumps(second).encode('ascii')))
            return append(make) if before_append else event
        journal._append=interleave
        first=TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now)
        self.assertIsNone(self.reserve(first))
        self.assertEqual(len(journal.state),2)
        self.assertEqual(sorted(e['reserved_at'] for e in journal.state.values()),[1001,1002])
        with self.assertRaises(CustodyDenied):first.reserve(json.dumps(self.sample()).encode('ascii'))
        with self.assertRaises(CustodyDenied):TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now).reserve(json.dumps(second).encode('ascii'))
    def test_valid_later_commit_before_append_does_not_block_request(self):
        self.interleaved_reservation(True)
    def test_valid_later_commit_before_readback_does_not_block_request(self):
        self.interleaved_reservation(False)
    def test_readback_sequence_requires_bounded_exact_integer(self):
        for sequence in (0,-1,True,1.0,1<<63):
            journal=FixtureJournal();current=journal._current
            def readback():
                _,head,state=current();return sequence,head,state
            journal._current=readback
            with self.subTest(sequence=sequence),self.assertRaises(CustodyDenied):self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001))
            self.assertEqual(len(journal.state),1)
    def test_readback_sequence_must_match_unique_append_only_projection(self):
        journal=FixtureJournal();current=journal._current
        def collapsed():
            sequence,head,state=current();return sequence+1,head,state
        journal._current=collapsed
        with self.assertRaises(CustodyDenied):self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001))
        journal._current=current
        restarted=TreasuryJitReservationLedger(journal=journal,clock=lambda:1001)
        with self.assertRaises(CustodyDenied):self.reserve(restarted)
        value=self.sample();value['nonce']='a'*64
        self.assertIsNone(self.reserve(restarted,value))
        self.assertEqual(len(journal.state),2)
    def test_adapter_denial_details_are_not_returned_or_formatted(self):
        sentinel='PUBLIC_TEST_ADAPTER_DETAIL_NOT_FOR_CALLER'
        for port in ('_append','_current'):
            journal=FixtureJournal()
            def fail(*args):raise CustodyDenied(sentinel)
            setattr(journal,port,fail)
            with self.subTest(port=port),self.assertRaises(CustodyDenied) as caught:
                self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001))
            self.assertEqual(str(caught.exception),'TREASURY_JIT_RESERVATION_UNCERTAIN')
            self.assertTrue(caught.exception.__suppress_context__)
            self.assertNotIn(sentinel,''.join(traceback.format_exception(caught.exception)))
    def test_adapter_exception_argument_hooks_are_not_invoked(self):
        calls=[]
        class Active:
            def __str__(self):calls.append('str');return 'public fixture'
            def __repr__(self):calls.append('repr');return 'public fixture'
        for kind in (CustodyDenied,RuntimeError):
            journal=FixtureJournal()
            def fail(make):raise kind(Active())
            journal._append=fail
            with self.subTest(kind=kind.__name__),self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_RESERVATION_UNCERTAIN$'):
                self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001))
        self.assertEqual(calls,[])
    def test_uncertain_commit_burns_nonce_without_blocking_new_nonce(self):
        journal=FixtureJournal();ledger=TreasuryJitReservationLedger(journal=journal,clock=lambda:1001)
        journal.uncertain=True
        with self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_RESERVATION_UNCERTAIN$'):self.reserve(ledger)
        journal.uncertain=False
        restarted=TreasuryJitReservationLedger(journal=journal,clock=lambda:1001)
        with self.assertRaises(CustodyDenied):self.reserve(restarted)
        value=self.sample();value['nonce']='a'*64
        self.assertIsNone(self.reserve(restarted,value))
        self.assertEqual(len(journal.state),2)
    def poisoned_event(self,event,field,calls):
        class Active:
            def __eq__(self,other):calls.append('eq');return True
            def __ne__(self,other):calls.append('ne');return False
        class ActiveKey(str):
            __hash__=str.__hash__
            def __eq__(self,other):calls.append('key-eq');return str.__eq__(self,other)
        value=dict(event)
        if field=='key':
            saved=value.pop('state');value[ActiveKey('state')]=saved
        else:value[field]=Active()
        calls.clear();return value
    def test_active_persisted_values_and_keys_do_not_execute_hooks(self):
        for field in ('state','request_id','request_digest','reserved_at','key'):
            calls=[];journal=FixtureJournal()
            event={'request_id':'a'*64,'request_digest':'b'*64,'state':'treasury-jit-reserved-v1','reserved_at':1001}
            poisoned=self.poisoned_event(event,field,calls)
            journal._append=lambda make:make({'a'*64:poisoned})
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001))
            self.assertEqual(calls,[])
    def test_active_append_results_do_not_execute_hooks(self):
        for field in ('state','request_id','request_digest','reserved_at','key'):
            calls=[];journal=FixtureJournal();append=journal._append
            journal._append=lambda make:self.poisoned_event(append(make),field,calls)
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001))
            self.assertEqual(calls,[])
            self.assertEqual(len(journal.state),1)
    def test_active_anchored_readback_does_not_execute_hooks(self):
        for field in ('state','request_id','request_digest','reserved_at','key'):
            calls=[];journal=FixtureJournal()
            def readback():
                key=next(iter(journal.state))
                return 1,'a'*64,{key:self.poisoned_event(journal.state[key],field,calls)}
            journal._current=readback
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:1001))
            self.assertEqual(calls,[])
            self.assertEqual(len(journal.state),1)
    def sample(self):
        return dict(protocol='imortal-treasury-jit-intent-v1', tenant='tenant-1', account='account-1',
                    device='device-1', session='session-1', provider='provider-1', network='eip155:1',
                    audience='manual-signer-1', role='manual_wallet', immutable_key_version='1'*64,
                    exact_operation_digest='2'*64, consent='3'*64, nonce='4'*64,
                    authority_epoch=7, issued_at=1000, expiry=1060)
    def reserve(self, ledger, value=None, now=1001):
        ledger._journal.now=now
        return ledger.reserve(json.dumps(value or self.sample()).encode('ascii'))

    def test_single_use_and_restart(self):
        journal = FixtureJournal(); ledger = TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now)
        self.assertIsNone(self.reserve(ledger))
        with self.assertRaises(CustodyDenied): self.reserve(ledger)
        with self.assertRaises(CustodyDenied): self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now))
        self.assertEqual(len(journal.state),1)

    def test_rebinding_cannot_reuse_nonce(self):
        for field in ('device','session','provider','network','audience','role','immutable_key_version','exact_operation_digest','consent','authority_epoch'):
            with self.subTest(field=field):
                journal = FixtureJournal(); ledger = TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now); self.reserve(ledger)
                value = self.sample()
                if field == 'role': value[field] = 'agent_trade'
                elif field == 'authority_epoch': value[field] += 1
                elif len(str(value[field])) == 64: value[field] = 'a'*64
                else: value[field] += '-other'
                with self.assertRaises(CustodyDenied): self.reserve(ledger,value)

    def test_account_tenant_partition_and_new_nonce(self):
        journal = FixtureJournal(); ledger = TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now); self.reserve(ledger)
        for field in ('account','tenant','nonce'):
            value = self.sample(); value[field] = 'a'*64 if field=='nonce' else value[field]+'-other'
            self.reserve(ledger,value)
        self.assertEqual(len(journal.state),4)

    def test_concurrent_duplicate_has_one_winner(self):
        journal = FixtureJournal(); ledger = TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now)
        outcomes=[]; lock=threading.Lock()
        def attempt():
            try: self.reserve(ledger); outcome='reserved'
            except CustodyDenied: outcome='denied'
            with lock: outcomes.append(outcome)
        threads=[threading.Thread(target=attempt) for _ in range(16)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=5); self.assertFalse(thread.is_alive())
        self.assertEqual(outcomes.count('reserved'),1); self.assertEqual(outcomes.count('denied'),15)

    def test_uncertain_commit_never_retries_as_fresh(self):
        journal = FixtureJournal(); journal.uncertain=True; ledger = TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now)
        with self.assertRaises(CustodyDenied): self.reserve(ledger)
        journal.uncertain=False
        with self.assertRaises(CustodyDenied): self.reserve(ledger)

    def test_foreign_stream_and_clock_rollback(self):
        for event in ({'state':'foreign'}, {'request_id':'x','request_digest':'1'*64,'state':'treasury-jit-reserved-v1','reserved_at':True}):
            journal=FixtureJournal(); journal.state['x']=event
            with self.assertRaises(CustodyDenied): self.reserve(TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now))
        journal=FixtureJournal(); ledger=TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now); self.reserve(ledger,now=1002)
        value=self.sample(); value['nonce']='a'*64
        with self.assertRaises(CustodyDenied): self.reserve(ledger,value,now=1001)

    def test_malformed_or_expired_never_appends(self):
        journal=FixtureJournal(); ledger=TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now)
        with self.assertRaises(CustodyDenied): ledger.reserve(b'{}')
        with self.assertRaises(CustodyDenied): self.reserve(ledger,now=1060)
        self.assertEqual(journal.state,{})

    def test_unconfirmed_append_or_readback_denies(self):
        for mode in ('no-return','wrong-return','missing-record','changed-record','bad-snapshot','anchor-failure'):
            with self.subTest(mode=mode):
                class Broken(FixtureJournal):
                    def _append(self, make):
                        event=super()._append(make)
                        if mode=='no-return': return None
                        if mode=='wrong-return': return {**event,'request_digest':'b'*64}
                        return event
                    def _current(self):
                        if mode=='anchor-failure': raise CustodyDenied('JOURNAL_ANCHOR_MISMATCH')
                        if mode=='bad-snapshot': return None
                        seq, head, state=super()._current()
                        if mode=='missing-record': state={}
                        if mode=='changed-record':
                            for event in state.values(): event['request_digest']='b'*64
                        return seq,head,state
                with self.assertRaises(CustodyDenied): self.reserve(TreasuryJitReservationLedger(journal=Broken(),clock=lambda:1001))

    def test_persisted_digest_schema_denies(self):
        for field,bad in (('request_id','not-a-digest'),('request_digest',None),('request_digest','z'*64),('reserved_at',1<<63)):
            with self.subTest(field=field):
                journal=FixtureJournal(); ledger=TreasuryJitReservationLedger(journal=journal,clock=lambda:journal.now); self.reserve(ledger)
                key=next(iter(journal.state)); journal.state[key][field]=bad
                value=self.sample(); value['nonce']='b'*64
                with self.assertRaises(CustodyDenied): self.reserve(ledger,value)

    def test_expiry_during_io_burns_committed_nonce(self):
        for readings, committed in (([1001,1060],False),([1001,1001,1060],True),([1001,1001,1001,1060],True)):
            with self.subTest(readings=readings):
                journal=FixtureJournal(); ticks=iter(readings)
                ledger=TreasuryJitReservationLedger(journal=journal,clock=lambda:next(ticks))
                with self.assertRaises(CustodyDenied): self.reserve(ledger)
                self.assertEqual(bool(journal.state),committed)
                if committed:
                    retry=TreasuryJitReservationLedger(journal=journal,clock=lambda:1001)
                    with self.assertRaises(CustodyDenied): self.reserve(retry)

    def test_factory_clock_failure_or_rollback_denies(self):
        for readings in ([1001,1000],[1001,True],[1001,1001,1000],[1001,1001,1001,1000],[]):
            with self.subTest(readings=readings):
                journal=FixtureJournal(); ticks=iter(readings)
                ledger=TreasuryJitReservationLedger(journal=journal,clock=lambda:next(ticks))
                with self.assertRaises(CustodyDenied): self.reserve(ledger)
        with self.assertRaises(CustodyDenied): TreasuryJitReservationLedger(journal=FixtureJournal(),clock=None)


if __name__=='__main__': unittest.main()
