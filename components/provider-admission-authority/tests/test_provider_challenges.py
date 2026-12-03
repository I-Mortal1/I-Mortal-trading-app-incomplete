"""Real durable databases, explicitly DEVELOPMENT checkpoint fixtures only."""
import dataclasses
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from provider_authority import Request,AdmissionDenied,WIRE
from provider_challenges import AnchoredProviderChallenges,challenge_stream
from test_provider_authority import Fixture,PEER
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.checkpoint import CheckpointStore

class ChallengeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='imortal-provider-claims-');self.path=Path(self.tmp.name)
        self.f=Fixture();self.request=Request(*WIRE.unpack(self.f.packet)[1:]);self.fp=hashlib.sha256(self.f.der).digest()
        self.stream=challenge_stream(1,7,self.fp);self.anchor=CheckpointStore(self.path/'checkpoint',create=True,development_mode=True)
        self.anchor.enroll(self.stream,{'sequence':0,'head':GENESIS})
        self.journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor,bootstrap=True)
        self.allowed=True;self.reject_phase=None;self.store=self.make();self.digest=b'd'*32
    def tearDown(self):self.journal.close();self.anchor.close();self.tmp.cleanup()
    def authorize(self,phase,binding,expires,receipt):return self.allowed and phase!=self.reject_phase
    def make(self):return AnchoredProviderChallenges(self.journal,1,7,self.fp,4,self.authorize,lambda:self.f.now)
    def issue(self):return self.store.issue(self.request,PEER,1015)
    def claim(self):return self.store(self.request,PEER,self.digest,1015)
    def denied(self,fn):
        with self.assertRaises(AdmissionDenied):fn()
    def test_preissued_claim(self):self.assertTrue(self.issue());self.assertTrue(self.claim())
    def test_unknown_challenge(self):self.denied(self.claim);self.assertEqual(self.journal._current()[0],0)
    def test_replay(self):self.issue();self.claim();self.denied(self.claim)
    def test_duplicate_issue(self):self.issue();self.denied(self.issue)
    def test_same_nonce_changed_channel(self):
        self.issue();changed=dataclasses.replace(self.request,channel=b'x'*32)
        self.denied(lambda:self.store.issue(changed,PEER,1015));self.denied(lambda:self.store(changed,PEER,self.digest,1015))
    def test_wrong_peer(self):self.issue();self.denied(lambda:self.store(self.request,b'x'*32,self.digest,1015))
    def test_role_mismatch(self):self.denied(lambda:self.store.issue(dataclasses.replace(self.request,role=2),PEER,1015))
    def test_authority_mismatch(self):self.denied(lambda:self.store.issue(dataclasses.replace(self.request,version=8),PEER,1015))
    def test_expired(self):self.issue();self.f.now=1015;self.denied(self.claim)
    def test_lifetime_extension(self):self.issue();self.denied(lambda:self.store(self.request,PEER,self.digest,1016))
    def test_unknown_receipt_digest(self):self.issue();self.denied(lambda:self.store(self.request,PEER,bytes(32),1015))
    def test_policy_denial(self):self.allowed=False;self.denied(self.issue);self.assertEqual(self.journal._current()[0],0)
    def test_after_commit_revocation_keeps_spent(self):
        self.issue();self.reject_phase='claim-confirm';self.denied(self.claim);self.reject_phase=None;self.denied(self.claim)
    def test_reopen_preserves_spent(self):
        self.issue();self.claim();self.journal.close();self.journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor);self.store=self.make();self.denied(self.claim)
    def test_database_rollback_detected(self):
        self.issue();self.claim();self.journal.db.execute('DELETE FROM events WHERE seq=2');self.denied(self.claim)
    def test_unanchored_commit_quarantines(self):
        self.issue();self.anchor.compare_and_swap=lambda *args:False;self.denied(self.claim);self.denied(self.claim)
    def test_committed_anchor_reply_loss_stays_spent(self):
        self.issue();original=self.anchor.compare_and_swap
        def lost(*args):self.assertTrue(original(*args));raise RuntimeError('fixture reply lost')
        self.anchor.compare_and_swap=lost;self.denied(self.claim);self.anchor.compare_and_swap=original;self.denied(self.claim)
    def test_capacity_is_bounded(self):
        for i in range(4):self.store.issue(dataclasses.replace(self.request,nonce=bytes([i+1])*32),PEER,1015)
        self.denied(lambda:self.store.issue(dataclasses.replace(self.request,nonce=b'z'*32),PEER,1015))
    def test_other_stream_is_rejected(self):
        self.denied(lambda:AnchoredProviderChallenges(self.journal,2,7,self.fp,4,self.authorize,lambda:1001))
    def test_journal_cannot_be_rebound_after_enrollment(self):
        other='b'*64;self.anchor.enroll(other,{'sequence':0,'head':GENESIS});self.journal.stream=other;self.denied(self.issue)
    def test_generic_journal_event_rejected(self):
        self.journal.issue('a'*64,now=1001,ttl=14);self.denied(self.claim)
    def test_second_connection_cannot_replay(self):
        self.issue();other=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor)
        try:
            second=AnchoredProviderChallenges(other,1,7,self.fp,4,self.authorize,lambda:1001)
            self.claim();self.denied(lambda:second(self.request,PEER,self.digest,1015))
        finally:other.close()
    def test_competing_processes_only_one_claims(self):
        self.issue();pipes=[(os.pipe(),os.pipe()) for _ in range(2)];children=[]
        for i in range(2):
            pid=os.fork();self.assertGreaterEqual(pid,0)
            if pid==0:
                for j,(ready,go) in enumerate(pipes):
                    for fd in (*ready,*go):
                        if fd not in (pipes[i][0][1],pipes[i][1][0]):os.close(fd)
                self.journal.close();self.anchor.close()
                anchor=CheckpointStore(self.path/'checkpoint',development_mode=True)
                journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=anchor)
                store=AnchoredProviderChallenges(journal,1,7,self.fp,4,lambda *args:True,lambda:1001)
                os.write(pipes[i][0][1],b'r');assert os.read(pipes[i][1][0],1)==b'g'
                try:store(self.request,PEER,self.digest,1015);won=True
                except AdmissionDenied:won=False
                journal.close();anchor.close();os.write(pipes[i][0][1],b'1' if won else b'0');os._exit(0)
            children.append(pid)
        for ready,go in pipes:os.close(ready[1]);os.close(go[0]);self.assertEqual(os.read(ready[0],1),b'r')
        for ready,go in pipes:self.assertEqual(os.write(go[1],b'g'),1)
        results=[os.read(ready[0],1) for ready,go in pipes]
        for pid in children:
            _,status=os.waitpid(pid,0);self.assertTrue(os.WIFEXITED(status));self.assertEqual(os.WEXITSTATUS(status),0)
        for ready,go in pipes:os.close(ready[0]);os.close(go[1])
        self.assertEqual(sorted(results),[b'0',b'1']);self.denied(self.claim)
    def test_issuer_integration_requires_preissuance(self):
        authority=dataclasses.replace(self.f.authority,claim_challenge=self.store)
        self.denied(lambda:authority.handle(self.f.packet,PEER));self.assertEqual(self.f.signs,0)
        self.issue();self.assertEqual(len(authority.handle(self.f.packet,PEER)),96);self.denied(lambda:authority.handle(self.f.packet,PEER));self.assertEqual(self.f.signs,1)
    def test_signer_failure_does_not_refund(self):
        self.issue();authority=dataclasses.replace(self.f.authority,claim_challenge=self.store);self.f.sign_error=True
        self.denied(lambda:authority.handle(self.f.packet,PEER));self.f.sign_error=False;self.denied(lambda:authority.handle(self.f.packet,PEER));self.assertEqual(self.f.signs,1)

if __name__=='__main__':unittest.main()
