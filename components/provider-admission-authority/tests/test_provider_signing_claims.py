"""Durable signing spends; DEVELOPMENT anchors and fake KMS only."""
import dataclasses,hashlib,os,struct,tempfile,unittest
from pathlib import Path
from provider_authority import AdmissionAuthority,AdmissionDenied,ProviderSigningApproval,DOMAIN
from provider_challenges import AnchoredProviderChallenges,challenge_stream
from test_provider_hsm import Fixture,PEER,VERSION
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.checkpoint import CheckpointStore
PROOF=b'public-one-use-signing-authorization'

class SigningClaimTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='imortal-signing-claim-');self.path=Path(self.tmp.name)
        self.f=Fixture();self.request=self.f.request;self.digest=self.f.digest;self.fp=self.request.fingerprint
        self.stream=challenge_stream(1,7,self.fp);self.anchor=CheckpointStore(self.path/'checkpoint',create=True,development_mode=True)
        self.anchor.enroll(self.stream,{'sequence':0,'head':GENESIS})
        self.journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor,bootstrap=True)
        self.reject=None;self.proof=PROOF;self.store=self.make()
    def tearDown(self):self.journal.close();self.anchor.close();self.tmp.cleanup()
    def authorize(self,phase,*args):return phase!=self.reject
    def signing(self,version,binding,issued,expires,digest):
        self.assertEqual((version,binding['nonce'],issued,expires,digest),(VERSION,self.request.nonce.hex(),1001,1015,self.digest));return self.proof
    def make(self,journal=None):return AnchoredProviderChallenges(journal or self.journal,1,7,self.fp,4,self.authorize,lambda:self.f.now,VERSION,self.signing)
    def prepare(self):self.assertTrue(self.store.issue(self.request,PEER,1015));self.assertTrue(self.store(self.request,PEER,self.digest,1015))
    def spend(self):return self.store.claim_signing(VERSION,self.request,PEER,self.digest,1015)
    def denied(self,fn):
        with self.assertRaises(AdmissionDenied):fn()
    def test_valid(self):self.prepare();self.assertEqual(self.spend(),ProviderSigningApproval(1001,PROOF));self.assertEqual(self.journal._current()[0],3)
    def test_unknown_challenge(self):self.denied(self.spend);self.assertEqual(self.journal._current()[0],0)
    def test_unclaimed_challenge(self):self.store.issue(self.request,PEER,1015);self.denied(self.spend)
    def test_replay(self):self.prepare();self.spend();self.denied(self.spend)
    def test_cannot_reissue(self):self.prepare();self.spend();self.denied(lambda:self.store.issue(self.request,PEER,1015))
    def test_challenge_cannot_be_reclaimed(self):self.prepare();self.spend();self.denied(lambda:self.store(self.request,PEER,self.digest,1015))
    def test_wrong_kms_version(self):self.prepare();self.denied(lambda:self.store.claim_signing(VERSION+'2',self.request,PEER,self.digest,1015))
    def test_wrong_digest(self):self.prepare();self.denied(lambda:self.store.claim_signing(VERSION,self.request,PEER,b'x'*32,1015))
    def test_wrong_peer(self):self.prepare();self.denied(lambda:self.store.claim_signing(VERSION,self.request,b'x'*32,self.digest,1015))
    def test_wrong_channel(self):self.prepare();self.denied(lambda:self.store.claim_signing(VERSION,dataclasses.replace(self.request,channel=b'x'*32),PEER,self.digest,1015))
    def test_expired(self):self.prepare();self.f.now=1015;self.denied(self.spend)
    def test_future_issued_time(self):
        self.store.issue(self.request,PEER,1015)
        digest=hashlib.sha256(DOMAIN+self.f.packet[8:]+struct.pack('>QQI',1002,1015,1)).digest()
        self.store(self.request,PEER,digest,1015);self.denied(lambda:self.store.claim_signing(VERSION,self.request,PEER,digest,1015))
    def test_expiry_extension(self):self.prepare();self.denied(lambda:self.store.claim_signing(VERSION,self.request,PEER,self.digest,1016))
    def test_unconfigured_signing_denies(self):
        self.prepare();legacy=AnchoredProviderChallenges(self.journal,1,7,self.fp,4,self.authorize,lambda:self.f.now)
        self.denied(lambda:legacy.claim_signing(VERSION,self.request,PEER,self.digest,1015))
    def test_sign_policy_denial(self):self.prepare();self.reject='sign';self.denied(self.spend);self.assertEqual(self.journal._current()[0],2)
    def test_empty_proof(self):self.prepare();self.proof=b'';self.denied(self.spend);self.assertEqual(self.journal._current()[0],2)
    def test_oversized_proof(self):self.prepare();self.proof=b'x'*8193;self.denied(self.spend)
    def test_post_commit_revocation_stays_spent(self):self.prepare();self.reject='sign-confirm';self.denied(self.spend);self.reject=None;self.denied(self.spend);self.assertEqual(self.journal._current()[0],3)
    def test_reopen_preserves_spent(self):
        self.prepare();self.spend();self.journal.close();self.journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor);self.store=self.make();self.denied(self.spend)
    def test_rollback_detected(self):self.prepare();self.spend();self.journal.db.execute('DELETE FROM events WHERE seq=3');self.denied(self.spend)
    def test_anchor_denial_quarantines(self):self.prepare();self.anchor.compare_and_swap=lambda *a:False;self.denied(self.spend);self.denied(self.spend)
    def test_lost_anchor_reply_stays_spent(self):
        self.prepare();original=self.anchor.compare_and_swap
        def lost(*args):self.assertTrue(original(*args));raise RuntimeError('SENSITIVE_TEST_SENTINEL')
        self.anchor.compare_and_swap=lost;self.denied(self.spend);self.anchor.compare_and_swap=original;self.denied(self.spend)
    def test_second_connection_cannot_replay(self):
        self.prepare();other=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=self.anchor)
        try:
            second=self.make(other);self.spend();self.denied(lambda:second.claim_signing(VERSION,self.request,PEER,self.digest,1015))
        finally:other.close()
    def test_proof_not_journaled(self):
        self.prepare();self.spend();payload=''.join(row[0] for row in self.journal.db.execute('SELECT payload FROM events'))
        self.assertNotIn(PROOF.decode(),payload);self.assertIn(hashlib.sha256(PROOF).hexdigest(),payload)
    def test_hsm_issuer_integration(self):
        self.store.issue(self.request,PEER,1015)
        self.f.signer.verify_provenance=lambda fp,proof,digest:proof==PROOF and digest==self.digest
        adapter=dataclasses.replace(self.f.adapter,claim_signing=self.store.claim_signing)
        authority=AdmissionAuthority(1,7,self.f.der,frozenset((PEER,)),lambda *a:True,lambda *a:True,self.store,adapter,lambda:self.f.now,lambda:self.f.tick)
        self.assertEqual(len(authority.handle(self.f.packet,PEER)),96);self.denied(lambda:authority.handle(self.f.packet,PEER));self.assertEqual(self.f.signs,1)
    def test_competing_processes_one_spend(self):
        self.prepare();pipes=[(os.pipe(),os.pipe()) for _ in range(2)];children=[]
        for i in range(2):
            pid=os.fork();self.assertGreaterEqual(pid,0)
            if pid==0:
                for ready,go in pipes:
                    for fd in (*ready,*go):
                        if fd not in (pipes[i][0][1],pipes[i][1][0]):os.close(fd)
                self.journal.close();self.anchor.close();anchor=CheckpointStore(self.path/'checkpoint',development_mode=True)
                journal=AuthorizationJournal(self.path/'journal',stream=self.stream,anchor=anchor)
                store=AnchoredProviderChallenges(journal,1,7,self.fp,4,lambda *a:True,lambda:1001,VERSION,lambda *a:PROOF)
                os.write(pipes[i][0][1],b'r');assert os.read(pipes[i][1][0],1)==b'g'
                try:store.claim_signing(VERSION,self.request,PEER,self.digest,1015);won=True
                except AdmissionDenied:won=False
                journal.close();anchor.close();os.write(pipes[i][0][1],b'1' if won else b'0');os._exit(0)
            children.append(pid)
        for ready,go in pipes:os.close(ready[1]);os.close(go[0]);self.assertEqual(os.read(ready[0],1),b'r')
        for ready,go in pipes:self.assertEqual(os.write(go[1],b'g'),1)
        results=[os.read(ready[0],1) for ready,go in pipes]
        for pid in children:
            _,status=os.waitpid(pid,0);self.assertTrue(os.WIFEXITED(status));self.assertEqual(os.WEXITSTATUS(status),0)
        for ready,go in pipes:os.close(ready[0]);os.close(go[1])
        self.assertEqual(sorted(results),[b'0',b'1']);self.denied(self.spend)
    def test_expiry_during_authorization(self):
        self.prepare()
        def authorize(*args):self.f.now=1015;return PROOF
        self.store=dataclasses.replace(self.store,authorize_signing=authorize);self.denied(self.spend)
    def test_clock_rollback_during_authorization(self):
        self.prepare()
        def authorize(*args):self.f.now=1000;return PROOF
        self.store=dataclasses.replace(self.store,authorize_signing=authorize);self.denied(self.spend)
    def test_terminal_receipt_corruption_rejected(self):
        self.prepare();self.spend();event=next(iter(self.journal._current()[2].values()));event={**event,'issued_at':1000}
        self.journal._append(lambda state:event);self.denied(self.spend)
    def test_invalid_kms_enrollment(self):self.denied(lambda:dataclasses.replace(self.store,kms_version='https://untrusted.invalid'))
    def test_non_integer_bindings_never_commit(self):
        for fields in ({'role':True},{'role':1.0},{'version':7.0}):
            with self.subTest(fields=fields):
                self.denied(lambda:self.store.issue(dataclasses.replace(self.request,**fields),PEER,1015))
                self.assertEqual(self.journal._current()[0],0)

if __name__=='__main__':unittest.main()
