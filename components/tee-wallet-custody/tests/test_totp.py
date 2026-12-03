import hmac
import hashlib
import tempfile
import unittest
from pathlib import Path
from imortal_custody.common import CustodyDenied
from imortal_custody.checkpoint import CheckpointStore
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.totp import TotpVerifier,JournalTotpReplayGuard

class TotpTests(unittest.TestCase):
    def setUp(self):
        self.now=59;self.allowed=True;self.mac_calls=0
        self.tmp=tempfile.TemporaryDirectory();root=Path(self.tmp.name)
        self.anchor=CheckpointStore(root/'anchor',create=True,development_mode=True);self.anchor.enroll('a'*64,{'sequence':0,'head':GENESIS})
        self.journal=AuthorizationJournal(root/'journal',stream='a'*64,anchor=self.anchor,bootstrap=True)
        outer=self
        class Mac:
            def hmac_sha1(_,factor,data):outer.mac_calls+=1;return hmac.new(b'12345678901234567890',data,hashlib.sha1).digest()
        class Attempts:
            def reserve(_,factor,now):return outer.allowed
            def is_current(_,factor,now):return outer.allowed
        self.verifier=TotpVerifier(mac_provider=Mac(),attempt_authority=Attempts(),replay_guard=JournalTotpReplayGuard(self.journal),clock=lambda:self.now,digits=8)
    def tearDown(self):self.journal.close();self.anchor.close();self.tmp.cleanup()
    def test_rfc6238_sha1_vectors_including_post2038(self):
        # RFC 6238 Appendix B published test vectors (not generated expectations).
        for time,code in [(59,'94287082'),(1111111109,'07081804'),(1111111111,'14050471'),(1234567890,'89005924'),(2000000000,'69279037'),(20000000000,'65353130')]:
            self.now=time;self.assertTrue(self.verifier.verify('b'*64,code))
    def test_replay_is_durably_denied(self):
        self.verifier.verify('b'*64,'94287082')
        with self.assertRaises(CustodyDenied):self.verifier.verify('b'*64,'94287082')
    def test_denied_attempt_does_not_access_secret(self):
        self.allowed=False
        with self.assertRaises(CustodyDenied):self.verifier.verify('b'*64,'94287082')
        self.assertEqual(self.mac_calls,0)
    def test_invalid_expired_codes_and_unconfigured_default(self):
        for code in ('12345678','９４２８７０８２','94287082x',''):
            with self.assertRaises(CustodyDenied):self.verifier.verify('b'*64,code)
        self.now=180
        with self.assertRaises(CustodyDenied):self.verifier.verify('b'*64,'94287082')
        with self.assertRaises(CustodyDenied):TotpVerifier().verify('b'*64,'94287082')
    def test_anchored_rate_limits_and_clock_rollback(self):
        from imortal_custody.totp import JournalTotpAttemptAuthority
        authority=JournalTotpAttemptAuthority(journal=self.journal,is_current=lambda *_:True)
        for _ in range(5):self.assertTrue(authority.reserve('b'*64,1000))
        with self.assertRaises(CustodyDenied):authority.reserve('b'*64,1000)
        with self.assertRaises(CustodyDenied):authority.reserve('c'*64,999)
        self.assertTrue(authority.reserve('b'*64,1300))
    def test_revoked_factor_never_reserves(self):
        from imortal_custody.totp import JournalTotpAttemptAuthority
        authority=JournalTotpAttemptAuthority(journal=self.journal,is_current=lambda *_:False)
        with self.assertRaises(CustodyDenied):authority.reserve('b'*64,1000)
        self.assertEqual(self.journal._current()[0],0)
    def test_revocation_during_mac_denies(self):
        original=self.verifier.mac.hmac_sha1
        def revoke(factor,data):
            self.allowed=False
            return original(factor,data)
        self.verifier.mac.hmac_sha1=revoke
        with self.assertRaises(CustodyDenied):self.verifier.verify('b'*64,'94287082')
    def test_slow_or_backwards_clock_denies(self):
        for after in (58,65):
            ticks=iter((59,after));self.verifier.clock=lambda:next(ticks)
            with self.assertRaises(CustodyDenied):self.verifier.verify('b'*64,'94287082')
