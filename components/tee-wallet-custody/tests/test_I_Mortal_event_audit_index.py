"""I_Mortal public audit-index fixtures; no actual receipts or execution proof."""
import json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied,canonical
from imortal_custody.treasury_event_audit import parse_public_event_audit_index,check_public_event_audit_successor

class Tests(unittest.TestCase):
    def sample(self):
        value={n:'a'*64 for n in ('event_id','pre_key_request_digest','account_digest','device_identity_digest','key_fingerprint',
          'key_version_digest','operation_digest','policy_digest','runtime_digest','dependencies_digest',
          'admission_receipt_digest','key_creation_receipt_digest','reservation_receipt_digest','checkpoint_digest')}
        value.update({n:None for n in ('jit_intent_digest','signer_receipt_digest','signature_digest',
          'outcome_receipt_digest','disable_receipt_digest','destruction_receipt_digest')})
        return {**value,'protocol':'imortal-event-audit-index-v1','sequence':1,'previous_record_digest':None,
          'created_at':1000,'expires_at':1060,'recorded_at':1002,'signed_at':None,'signing_uses':0,
          'status':'unused','destruction_status':'pending'}
    def parse(self,v):return parse_public_event_audit_index(canonical(v))
    def test_unused_roundtrip_is_explicitly_unverified(self):
        value=self.sample();record=self.parse(value)
        self.assertEqual(json.loads(record.canonical),value)
        self.assertIn('unverified',repr(record));self.assertNotIn('a'*64,repr(record))
        self.assertEqual(record.digest(),self.parse(value).digest())
    def test_signed_requires_use_time_and_receipt_links(self):
        v=self.sample();v.update(status='signed',signing_uses=1,signed_at=1001)
        for n in ('jit_intent_digest','signer_receipt_digest','signature_digest'):v[n]='b'*64
        self.parse(v)
        for name in ('jit_intent_digest','signer_receipt_digest','signature_digest','signed_at'):
            changed={**v,name:None}
            with self.subTest(field=name),self.assertRaises(CustodyDenied):self.parse(changed)
    def test_uncertain_use_is_not_invented_success(self):
        v=self.sample();v.update(status='uncertain',signing_uses=None);self.parse(v)
        v['status']='signed'
        with self.assertRaises(CustodyDenied):self.parse(v)
    def test_expired_claim_cannot_predate_expiry(self):
        v=self.sample();v['status']='expired'
        with self.assertRaises(CustodyDenied):self.parse(v)
        v['recorded_at']=1060;self.parse(v)
    def test_destruction_needs_separate_disable_and_destruction_receipts(self):
        v=self.sample();v.update(destruction_status='destroyed')
        with self.assertRaises(CustodyDenied):self.parse(v)
        v['destruction_receipt_digest']='b'*64
        with self.assertRaises(CustodyDenied):self.parse(v)
        v['disable_receipt_digest']='c'*64;self.parse(v)
    def test_missing_required_measurement_or_event_binding_denies(self):
        for name in ('runtime_digest','dependencies_digest','event_id','key_fingerprint','operation_digest','checkpoint_digest'):
            v=self.sample();del v[name]
            with self.subTest(field=name),self.assertRaises(CustodyDenied):self.parse(v)
    def test_unknown_secret_or_authority_fields_deny(self):
        for name in ('private_key','credentials','jit_handle','raw_prompt','accepted'):
            with self.subTest(field=name),self.assertRaises(CustodyDenied):self.parse({**self.sample(),name:'PUBLIC CANARY'})
    def test_lifetime_sequence_and_exact_types_deny(self):
        for name,item in (('expires_at',1061),('expires_at',1000),('recorded_at',999),('sequence',0),
                          ('sequence',True),('signing_uses',True),('signing_uses',2),('previous_record_digest','b'*64)):
            with self.subTest(field=name,item=item),self.assertRaises(CustodyDenied):self.parse({**self.sample(),name:item})
        v=self.sample();v.update(sequence=2,previous_record_digest='b'*64);self.parse(v)
    def test_noncanonical_duplicate_oversized_and_active_input_deny(self):
        for raw in (json.dumps(self.sample()).encode(),b'{"sequence":1,"sequence":2}',b' '*8193,b'\xff',object()):
            with self.assertRaises(CustodyDenied):parse_public_event_audit_index(raw)

    def successor(self,before):
        return {**before,'sequence':before['sequence']+1,'recorded_at':before['recorded_at']+1,
                'previous_record_digest':self.parse(before).digest(),'checkpoint_digest':'b'*64}
    def test_unused_event_can_append_destruction_without_signing_again(self):
        before=self.sample();after=self.successor(before)
        after.update(destruction_status='destroyed',disable_receipt_digest='c'*64,destruction_receipt_digest='d'*64)
        self.assertIsNone(check_public_event_audit_successor(canonical(before),canonical(after)))
    def test_chain_replay_sequence_or_identity_substitution_denies(self):
        before=self.sample();after=self.successor(before)
        for name,item in (('event_id','c'*64),('key_fingerprint','c'*64),('operation_digest','c'*64),
                          ('runtime_digest','c'*64),('expires_at',1059),('sequence',3),
                          ('previous_record_digest','c'*64),('recorded_at',1001)):
            with self.subTest(field=name),self.assertRaises(CustodyDenied):
                check_public_event_audit_successor(canonical(before),canonical({**after,name:item}))
        with self.assertRaises(CustodyDenied):check_public_event_audit_successor(canonical(before),canonical(before))
    def signed(self,value):
        return {**value,'status':'signed','signing_uses':1,'signed_at':1001,
                'jit_intent_digest':'c'*64,'signer_receipt_digest':'d'*64,'signature_digest':'e'*64}
    def test_signed_receipts_and_use_count_cannot_be_erased(self):
        before=self.signed(self.sample());after=self.successor(before)
        check_public_event_audit_successor(canonical(before),canonical(after))
        for name in ('signature_digest','signer_receipt_digest','jit_intent_digest'):
            with self.subTest(field=name),self.assertRaises(CustodyDenied):
                check_public_event_audit_successor(canonical(before),canonical({**after,name:'f'*64}))
        erased=self.successor(self.sample());erased['previous_record_digest']=self.parse(before).digest()
        with self.assertRaises(CustodyDenied):check_public_event_audit_successor(canonical(before),canonical(erased))
    def test_destroyed_key_cannot_reopen(self):
        before=self.sample();before.update(destruction_status='destroyed',disable_receipt_digest='c'*64,destruction_receipt_digest='d'*64)
        after=self.successor(before);after.update(destruction_status='pending',destruction_receipt_digest=None)
        with self.assertRaises(CustodyDenied):check_public_event_audit_successor(canonical(before),canonical(after))
    def test_uncertainty_can_resolve_only_preexisting_signing_use(self):
        before=self.sample();before.update(status='uncertain',signing_uses=None)
        after=self.signed(self.successor(before))
        check_public_event_audit_successor(canonical(before),canonical(after))
        after.update(signed_at=1003)
        with self.assertRaises(CustodyDenied):check_public_event_audit_successor(canonical(before),canonical(after))
    def test_unused_terminal_event_cannot_later_sign(self):
        before=self.sample();after=self.signed(self.successor(before))
        with self.assertRaises(CustodyDenied):check_public_event_audit_successor(canonical(before),canonical(after))

if __name__=='__main__':unittest.main()
