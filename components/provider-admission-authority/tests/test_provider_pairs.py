"""Paired ledger with real databases, DEVELOPMENT checkpoint fixtures only."""
import dataclasses
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from provider_authority import Request,AdmissionDenied,WIRE
from provider_pairs import AnchoredProviderPairs,pair_stream
from test_provider_authority import Fixture,PEER
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.checkpoint import CheckpointStore

class PairTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='imortal-provider-pairs-');self.path=Path(self.tmp.name)
        self.fixtures=(Fixture(1),Fixture(2));self.pair=tuple(Request(*WIRE.unpack(f.packet)[1:]) for f in self.fixtures)
        self.realm=b'r'*32;self.profiles=tuple((q.version,q.fingerprint) for q in self.pair);self.stream=pair_stream(self.realm,self.profiles)
        self.anchor=CheckpointStore(self.path/'checkpoint',create=True,development_mode=True);self.anchor.enroll(self.stream,{'sequence':0,'head':GENESIS})
        self.journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor,bootstrap=True)
        self.now=1001;self.allowed=True;self.reject_phase=None;self.store=self.make()
    def tearDown(self):self.journal.close();self.anchor.close();self.tmp.cleanup()
    def authorize(self,phase,binding,expires):return self.allowed and phase!=self.reject_phase
    def make(self):return AnchoredProviderPairs(self.journal,self.realm,self.profiles,4,self.authorize,lambda:self.now)
    def issue(self):return self.store.issue(self.pair,PEER,1015)
    def consume(self):return self.store.consume(self.pair,PEER,1015)
    def denied(self,fn):
        with self.assertRaises(AdmissionDenied):fn()
    def changed(self,**values):return (self.pair[0],dataclasses.replace(self.pair[1],**values))
    def test_full_pair(self):self.assertTrue(self.issue());self.assertTrue(self.consume());self.assertEqual(self.journal._current()[0],2)
    def test_unknown(self):self.denied(self.consume);self.assertEqual(self.journal._current()[0],0)
    def test_replay(self):self.issue();self.consume();self.denied(self.consume)
    def test_duplicate_issuance(self):self.issue();self.denied(self.issue)
    def test_no_half_pair_consumption(self):
        self.issue();self.denied(lambda:self.store.consume(self.pair[:1],PEER,1015));self.assertEqual(self.journal._current()[0],1);self.assertTrue(self.consume())
    def test_role_order(self):self.denied(lambda:self.store.issue(self.pair[::-1],PEER,1015))
    def test_workload_mismatch(self):self.denied(lambda:self.store.issue(self.changed(workload=b'x'*32),PEER,1015))
    def test_nonce_mismatch(self):self.denied(lambda:self.store.issue(self.changed(nonce=b'x'*32),PEER,1015))
    def test_start_mismatch(self):self.denied(lambda:self.store.issue(self.changed(started=1001),PEER,1015))
    def test_duplicate_role_binding(self):self.denied(lambda:self.store.issue(self.changed(role_binding=self.pair[0].role_binding),PEER,1015))
    def test_duplicate_channel(self):self.denied(lambda:self.store.issue(self.changed(channel=self.pair[0].channel),PEER,1015))
    def test_fingerprint_mismatch(self):self.denied(lambda:self.store.issue(self.changed(fingerprint=b'x'*32),PEER,1015))
    def test_version_mismatch(self):self.denied(lambda:self.store.issue(self.changed(version=8),PEER,1015))
    def test_nonce_cannot_be_rebound(self):
        self.issue();pair=self.changed(channel=b'x'*32);self.denied(lambda:self.store.issue(pair,PEER,1015));self.denied(lambda:self.store.consume(pair,PEER,1015))
    def test_wrong_peer(self):self.issue();self.denied(lambda:self.store.consume(self.pair,b'x'*32,1015))
    def test_expired(self):self.issue();self.now=1015;self.denied(self.consume)
    def test_lifetime_extension(self):self.issue();self.denied(lambda:self.store.consume(self.pair,PEER,1016))
    def test_policy_denial(self):self.allowed=False;self.denied(self.issue);self.assertEqual(self.journal._current()[0],0)
    def test_after_commit_revocation_keeps_pair_spent(self):self.issue();self.reject_phase='consume-pair-confirm';self.denied(self.consume);self.reject_phase=None;self.denied(self.consume)
    def test_reopen_preserves_spent(self):
        self.issue();self.consume();self.journal.close();self.journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor);self.store=self.make();self.denied(self.consume)
    def test_rollback_detected(self):self.issue();self.consume();self.journal.db.execute('DELETE FROM events WHERE seq=2');self.denied(self.consume)
    def test_failed_cas_quarantines(self):self.issue();self.anchor.compare_and_swap=lambda *args:False;self.denied(self.consume);self.denied(self.consume)
    def test_committed_cas_reply_loss_stays_spent(self):
        self.issue();original=self.anchor.compare_and_swap
        def lost(*args):self.assertTrue(original(*args));raise RuntimeError('fixture reply loss')
        self.anchor.compare_and_swap=lost;self.denied(self.consume);self.anchor.compare_and_swap=original;self.denied(self.consume)
    def test_capacity(self):
        for i in range(4):self.store.issue(tuple(dataclasses.replace(q,nonce=bytes([i+1])*32) for q in self.pair),PEER,1015)
        self.denied(lambda:self.store.issue(tuple(dataclasses.replace(q,nonce=b'z'*32) for q in self.pair),PEER,1015))
    def test_other_realm(self):self.denied(lambda:AnchoredProviderPairs(self.journal,b'x'*32,self.profiles,4,self.authorize,lambda:1001))
    def test_journal_rebinding(self):
        self.anchor.enroll('b'*64,{'sequence':0,'head':GENESIS});self.journal.stream='b'*64;self.denied(self.issue)
    def test_foreign_journal_event(self):self.journal.issue('a'*64,now=1001,ttl=14);self.denied(self.consume)
    def test_second_connection_replay(self):
        self.issue();other=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor)
        try:
            second=AnchoredProviderPairs(other,self.realm,self.profiles,4,self.authorize,lambda:1001);self.consume();self.denied(lambda:second.consume(self.pair,PEER,1015))
        finally:other.close()
    def test_mutable_pair_rejected(self):self.denied(lambda:self.store.issue(list(self.pair),PEER,1015))
    def test_earliest_receipt_expiry_recorded(self):
        self.issue();self.assertTrue(self.store.consume(self.pair,PEER,1010));event=next(iter(self.journal._current()[2].values()));self.assertEqual(event['consumed_expiry'],1010);self.denied(self.consume)
    def test_boolean_clock_rejected(self):self.now=True;self.denied(self.issue)
    def test_competing_processes_only_one_consumes_pair(self):
        self.issue();pipes=[(os.pipe(),os.pipe()) for _ in range(2)];children=[]
        for i in range(2):
            pid=os.fork();self.assertGreaterEqual(pid,0)
            if not pid:
                for ready,go in pipes:
                    for fd in (*ready,*go):
                        if fd not in (pipes[i][0][1],pipes[i][1][0]):os.close(fd)
                self.journal.close();self.anchor.close();anchor=CheckpointStore(self.path/'checkpoint',development_mode=True);journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=anchor)
                store=AnchoredProviderPairs(journal,self.realm,self.profiles,4,lambda *args:True,lambda:1001);os.write(pipes[i][0][1],b'r');assert os.read(pipes[i][1][0],1)==b'g'
                try:store.consume(self.pair,PEER,1015);won=True
                except AdmissionDenied:won=False
                journal.close();anchor.close();os.write(pipes[i][0][1],b'1' if won else b'0');os._exit(0)
            children.append(pid)
        for ready,go in pipes:os.close(ready[1]);os.close(go[0]);self.assertEqual(os.read(ready[0],1),b'r')
        for ready,go in pipes:self.assertEqual(os.write(go[1],b'g'),1)
        results=[os.read(ready[0],1) for ready,go in pipes]
        for pid in children:
            _,status=os.waitpid(pid,0);self.assertTrue(os.WIFEXITED(status));self.assertEqual(os.WEXITSTATUS(status),0)
        for ready,go in pipes:os.close(ready[0]);os.close(go[1])
        self.assertEqual(sorted(results),[b'0',b'1']);self.denied(self.consume)

if __name__=='__main__':unittest.main()
