"""I_Mortal cross-record PUBLIC fixtures; no verified proof, keys or signing."""
import hashlib,json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import canonical,CustodyDenied
from imortal_custody.treasury_event_intent import parse_public_pre_key_event
from imortal_custody.treasury_jit_intent import parse_public_signing_intent
from imortal_custody.treasury_event_audit import check_public_event_audit_binding
import test_I_Mortal_pre_key_event as event_fixture
import test_I_Mortal_event_audit_index as audit_fixture

class Tests(unittest.TestCase):
    def setUp(self):
        self.event=event_fixture.Tests().sample();self.audit=audit_fixture.Tests().sample()
        request=parse_public_pre_key_event(canonical(self.event),now=1000)
        self.audit.update(event_id=self.event['event_id'],pre_key_request_digest=request.digest(),
          account_digest=hashlib.sha256(b'I-MORTAL:AUDIT-ACCOUNT:V1\x00'+canonical({
            'tenant':self.event['tenant'],'account':self.event['account']})).hexdigest(),
          device_identity_digest=self.event['original_device_identity_digest'],
          operation_digest=self.event['exact_operation_digest'])
        self.final={k:v for k,v in self.event.items() if k not in ('event_id','original_device_identity_digest')}
        self.final.update(protocol='imortal-treasury-jit-intent-v1',immutable_key_version=self.audit['key_version_digest'])
    def check(self,final=None):
        return check_public_event_audit_binding(canonical(self.event),canonical(self.audit),
            final_intent_raw=None if final is None else canonical(final))
    def signed(self):
        self.audit.update(status='signed',signing_uses=1,signed_at=1001,
          signer_receipt_digest='d'*64,signature_digest='e'*64,
          jit_intent_digest=parse_public_signing_intent(canonical(self.final),now=self.final['issued_at']).digest())
    def test_unused_without_final_intent_is_structurally_bound(self):self.assertIsNone(self.check())
    def test_signed_event_matches_exact_final_key_and_intent(self):
        self.signed();self.assertIsNone(self.check(self.final))
    def test_signed_event_cannot_omit_final_intent(self):
        self.signed()
        with self.assertRaises(CustodyDenied):self.check()
    def test_foreign_event_account_or_operation_denies(self):
        for field,value in (('event_id','f'*64),('tenant','other-tenant'),('account','other-account'),
                            ('exact_operation_digest','f'*64),('original_device_identity_digest','f'*64)):
            self.setUp();self.event[field]=value
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.check()
    def test_rebound_final_scope_denies_even_with_matching_intent_digest(self):
        for field,value in (('role','agent_trade'),('device','other-device'),('nonce','f'*64),
                            ('immutable_key_version','f'*64),('network','eip155:2'),('consent','f'*64)):
            self.setUp();self.final[field]=value;self.signed()
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.check(self.final)
    def test_key_expiry_cannot_exceed_event_expiry(self):
        self.event['expiry']=1050
        self.audit['pre_key_request_digest']=parse_public_pre_key_event(canonical(self.event),now=1000).digest()
        with self.assertRaises(CustodyDenied):self.check()
    def test_final_intent_cannot_postdate_signing(self):
        self.final['issued_at']=1002;self.signed()
        with self.assertRaises(CustodyDenied):self.check(self.final)
    def test_structural_historical_check_does_not_need_live_credentials_or_clock(self):
        self.signed();self.audit['recorded_at']=2000
        self.assertIsNone(self.check(self.final))

if __name__=='__main__':unittest.main()
