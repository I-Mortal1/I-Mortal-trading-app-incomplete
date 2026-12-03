"""I_Mortal public pre-key data tests; no keys, journal, provider or signing."""
import json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.treasury_event_intent import parse_public_pre_key_event
from imortal_custody.treasury_jit_intent import ROLES,parse_public_signing_intent
from imortal_custody.treasury_jit_native_wire import encode_public_native_jit_request

class Tests(unittest.TestCase):
    def sample(self):
        return dict(protocol='imortal-pre-key-event-request-v1',tenant='tenant-1',account='account-1',
            device='device-1',session='session-1',provider='provider-1',network='eip155:1',
            audience='manual-signer-1',role='manual_wallet',event_id='1'*64,
            original_device_identity_digest='2'*64,exact_operation_digest='3'*64,
            consent='4'*64,nonce='5'*64,authority_epoch=7,issued_at=1000,expiry=1060)
    def raw(self,value=None):return json.dumps(self.sample() if value is None else value).encode('ascii')
    def test_all_roles_roundtrip_canonical_public_data(self):
        for role in ROLES:
            value=self.sample();value['role']=role
            record=parse_public_pre_key_event(self.raw(value),now=1001)
            self.assertEqual(json.loads(record.canonical),value)
            self.assertEqual(parse_public_pre_key_event(record.canonical,now=1001).digest(),record.digest())
    def test_every_scope_field_changes_correlation_digest(self):
        before=parse_public_pre_key_event(self.raw(),now=1001).digest()
        for field in ('event_id','original_device_identity_digest','exact_operation_digest','consent','nonce'):
            value=self.sample();value[field]='a'*64
            self.assertNotEqual(parse_public_pre_key_event(self.raw(value),now=1001).digest(),before)
    def test_cannot_be_used_as_final_signing_intent_or_native_request(self):
        for parser in (parse_public_signing_intent,encode_public_native_jit_request):
            with self.assertRaises(CustodyDenied):parser(self.raw(),now=1001)
    def test_no_key_handle_or_authorization_field_is_accepted(self):
        for field in ('immutable_key_version','private_key','jit_handle','approved','shell','policy_override'):
            value=self.sample();value[field]='PUBLIC REJECTION CANARY'
            with self.assertRaises(CustodyDenied):parse_public_pre_key_event(self.raw(value),now=1001)
    def test_missing_binding_and_invalid_time_deny(self):
        value=self.sample();del value['original_device_identity_digest']
        with self.assertRaises(CustodyDenied):parse_public_pre_key_event(self.raw(value),now=1001)
        for field,item in (('expiry',1061),('expiry',1001),('issued_at',True),('authority_epoch',0),('nonce','0'*64)):
            value=self.sample();value[field]=item
            with self.assertRaises(CustodyDenied):parse_public_pre_key_event(self.raw(value),now=1001)
    def test_duplicate_oversized_nonascii_and_active_inputs_deny(self):
        for raw in (b'{"protocol":"a","protocol":"b"}',b' '*4097,b'\xff',b'null',object()):
            with self.assertRaises(CustodyDenied):parse_public_pre_key_event(raw,now=1001)

if __name__=='__main__':unittest.main()
