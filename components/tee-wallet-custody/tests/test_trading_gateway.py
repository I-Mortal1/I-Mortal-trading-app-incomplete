"""Synthetic root and vendor signatures, real encrypted record workflow. No cloud."""
import base64,copy,unittest
import test_trading_operations as fixtures
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.trading_gateway import TradingGatewayProtocol
class TradingGatewayTests(unittest.TestCase):
 def setUp(self):
  self.f=fixtures.TradingOperationsTests();self.f.setUp();self.peer=True;self.fingerprint='a'*64;outer=self
  class Peers:
   def is_current(_,fingerprint,subject,now):return outer.peer and fingerprint==outer.fingerprint and subject==outer.f.f.subject
  class Attestation:
   def verify(_,token,binding,*,now,issued_at):
    outer.f.attestation_key.public_key().verify(base64.b64decode(token,validate=True),canonical(binding))
    return {'platform':'amd-sev-snp','binding_digest':digest(binding),'expires_at':1100}
  self.f.workflow.attestation=Attestation();self.protocol=TradingGatewayProtocol(workflow=self.f.workflow,peer_authority=Peers())
  c=self.f.challenge();binding=self.f.workflow.binding(self.f.request,c)
  self.body={'request':self.f.request,'challenge':c,'root_receipt':self.f.f.receipt(c),'vendor_token':base64.b64encode(self.f.attestation_key.sign(canonical(binding))).decode()}
 def tearDown(self):self.f.tearDown()
 def test_current_tls_peer_and_real_root_authorization_execute_once(self):
  result=self.protocol.handle(canonical(self.body),'a'*64);self.assertEqual(result['result'],{'id':'order-1'})
  with self.assertRaises(CustodyDenied):self.protocol.handle(canonical(self.body),'a'*64)
  self.assertEqual(self.f.effects,1)
 def test_unknown_or_revoked_tls_peer_never_decrypts(self):
  for fingerprint in ('b'*64,'a'*64):
   self.peer=fingerprint!='a'*64
   with self.assertRaises(CustodyDenied):self.protocol.handle(canonical(self.body),fingerprint)
  self.assertEqual(self.f.effects,0);self.assertEqual(self.f.f.key_uses,0)
 def test_peer_revocation_during_execution_withholds_reply(self):
  self.f.phase=lambda:setattr(self,'peer',False)
  with self.assertRaises(CustodyDenied):self.protocol.handle(canonical(self.body),'a'*64)
  self.assertEqual(self.f.effects,1)
 def test_no_caller_identity_credentials_urls_or_extra_fields(self):
  for field in ('accountId','apiKey','privateKey','url','attested'):
   with self.assertRaises(CustodyDenied):self.protocol.handle(canonical({**self.body,field:'forbidden'}),'a'*64)
  self.assertEqual(self.f.effects,0)
 def test_bad_root_or_vendor_signature_and_duplicate_json_are_rejected(self):
  for field in ('root_receipt','vendor_token'):
   body=copy.deepcopy(self.body);body[field]={} if field=='root_receipt' else 'bad'
   with self.assertRaises(CustodyDenied):self.protocol.handle(canonical(body),'a'*64)
  with self.assertRaises(CustodyDenied):self.protocol.handle(b'{"request":{},"request":{}}','a'*64)
  self.assertEqual(self.f.effects,0)
 def test_protocol_has_no_permissive_default_composition(self):
  with self.assertRaises(CustodyDenied):TradingGatewayProtocol(workflow=None,peer_authority=None)
