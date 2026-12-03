"""I_Mortal public generation-claim fixtures; no signature/commit authority."""
import hashlib,json,sys,unittest
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]),str(Path(__file__).resolve().parent)]
from imortal_custody.common import canonical,CustodyDenied
from imortal_custody.treasury_event_intent import parse_public_pre_key_event
from imortal_custody.treasury_generation_claim import check_public_generation_claim
import test_I_Mortal_pre_key_event as fixture

class Tests(unittest.TestCase):
    def setUp(self):
        self.event=fixture.Tests().sample();self.raw=canonical(self.event)
        h=lambda d,v:hashlib.sha256(d+canonical(v)).hexdigest()
        self.kw=dict(event_raw=self.raw,expected_attempt_ref='6'*64,expected_store_ref='7'*64,
          expected_store_epoch='8'*64,expected_peer_binding_digest='9'*64,expected_challenge='a'*64,
          expected_checkpoint_digest='b'*64,minimum_sequence=3,now=1002)
        v=self.event
        self.receipt=dict(protocol='imortal-pre-key-generation-claim-v1',
          account_ref=h(b'I-MORTAL:AUDIT-ACCOUNT:V1\x00',dict(tenant=v['tenant'],account=v['account'])),
          event_ref=h(b'I-MORTAL:PRE-KEY-EVENT-ID:V1\x00',dict(tenant=v['tenant'],account=v['account'],event_id=v['event_id'])),
          event_digest=parse_public_pre_key_event(self.raw,now=1002).digest(),attempt_ref='6'*64,
          store_ref='7'*64,store_epoch='8'*64,peer_binding_digest='9'*64,challenge='a'*64,
          checkpoint_digest='b'*64,committed=True,affected=1,sequence=3,observed_at=1001,issued_at=1001,expires_at=1016)
    def check(self,v=None,**changes):return check_public_generation_claim(canonical(self.receipt if v is None else v),**{**self.kw,**changes})
    def test_positive_consistency_returns_no_authority(self):self.assertIsNone(self.check())
    def test_foreign_attempt_store_channel_challenge_or_event_denies(self):
        for name in ('attempt_ref','store_ref','store_epoch','peer_binding_digest','challenge',
                     'checkpoint_digest','event_ref','event_digest','account_ref'):
            with self.subTest(field=name),self.assertRaises(CustodyDenied):self.check({**self.receipt,name:'c'*64})
    def test_uncommitted_wrong_count_sequence_and_boolean_types_deny(self):
        for name,value in (('committed',False),('affected',True),('affected',0),('sequence',True),('sequence',2)):
            with self.subTest(field=name),self.assertRaises(CustodyDenied):self.check({**self.receipt,name:value})
    def test_expired_future_overlong_and_stale_evidence_deny(self):
        for name,value in (('expires_at',1002),('expires_at',1017),('observed_at',1003),('issued_at',1003)):
            with self.subTest(field=name),self.assertRaises(CustodyDenied):self.check({**self.receipt,name:value})
        with self.assertRaises(CustodyDenied):self.check(now=1060)
    def test_changed_event_scope_denies(self):
        changed={**self.event,'role':'agent_trade'}
        with self.assertRaises(CustodyDenied):self.check(event_raw=canonical(changed))
    def test_missing_enrollment_fact_does_not_default_to_wire(self):
        for field in ('expected_store_ref','expected_attempt_ref','expected_challenge'):
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.check(**{field:None})
    def test_unknown_handle_secret_or_acceptance_fields_deny(self):
        for field in ('private_key','jit_handle','approved','generate_key'):
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.check({**self.receipt,field:'PUBLIC CANARY'})
    def test_duplicate_oversized_noncanonical_and_active_wire_deny(self):
        for wire in (json.dumps(self.receipt).encode(),b' '*4097,b'{"sequence":1,"sequence":2}',object()):
            with self.assertRaises(CustodyDenied):check_public_generation_claim(wire,**self.kw)

if __name__=='__main__':unittest.main()
