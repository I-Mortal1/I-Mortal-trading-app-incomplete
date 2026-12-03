import base64,hashlib,importlib.util,json,unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
spec=importlib.util.spec_from_file_location('encoded',Path(__file__).with_name('encoded_material.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def setUp(self):
  self.key=ed25519.Ed25519PrivateKey.generate()
  self.pem=self.key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
  self.der=self.key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
 def test_text_encodings(self):
  for encoding in ('utf-8','utf-16-le','utf-16-be','utf-32-le','utf-32-be'):
   with self.subTest(encoding=encoding):self.assertIn('PRIVATE_PEM_HEADER_REVIEW_REQUIRED',m.inspect_encoded(self.pem.decode().encode(encoding)))
 def test_wrapped_encodings(self):
  for data in (base64.b64encode(self.pem),base64.urlsafe_b64encode(self.pem),base64.b32encode(self.pem),self.pem.hex().encode(),base64.b64encode(base64.b64encode(self.pem))):
   with self.subTest(length=len(data)):self.assertIn('PRIVATE_PEM_HEADER_REVIEW_REQUIRED',m.inspect_encoded(b'"'+data+b'"'))
 def test_der_forms(self):
  for data in (self.der,self.der.hex().encode(),base64.b64encode(self.der)):
   self.assertIn('PARSEABLE_PRIVATE_DER_REVIEW_REQUIRED',m.inspect_encoded(data))
 def test_escape_forms(self):
  for data in (b''.join(('\\x%02x'%b).encode() for b in self.pem),b''.join(('\\u%04x'%b).encode() for b in self.pem),self.pem.replace(b'\n',b'\\n')):
   self.assertIn('PRIVATE_PEM_HEADER_REVIEW_REQUIRED',m.inspect_encoded(data))
 def test_url_and_html(self):
  from urllib.parse import quote_from_bytes
  for data in (quote_from_bytes(self.pem,safe='').encode(),b''.join(('&#%d;'%b).encode() for b in self.pem)):
   self.assertIn('PRIVATE_PEM_HEADER_REVIEW_REQUIRED',m.inspect_encoded(data))
 def test_base85_wrappers(self):
  for label,encoder in ((b'b85decode',base64.b85encode),(b'a85decode',base64.a85encode)):
   self.assertIn('PRIVATE_PEM_HEADER_REVIEW_REQUIRED',m.inspect_encoded(label+b'("'+encoder(self.pem)+b'")'))
 def test_public_der_and_public_pem_allowed(self):
  for data in (self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo),self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)):
   self.assertEqual(m.inspect_encoded(data),[])
 def test_jwk(self):
  self.assertIn('PRIVATE_JWK_REVIEW_REQUIRED',m.inspect_encoded(b'{"kty":"OKP","d":"synthetic"}'))
  self.assertEqual(m.inspect_encoded(b'{"kty":"OKP","x":"public"}'),[])
 def test_whitespace_and_encoded_jwk(self):
  private=b' \n\t{"kty":"OKP","d":"synthetic"}'
  for data in (private,base64.b64encode(private),private.hex().encode()):
   self.assertIn('PRIVATE_JWK_REVIEW_REQUIRED',m.inspect_encoded(data))
 def test_duplicate_fields_retain_overwritten_private_objects(self):
  raw=b'{"data":{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"},"da\\u0074a":{"kty":"OKP","x":"public"}}'
  for data in (raw,base64.b64encode(raw)):
   result=m.inspect_encoded(data)
   self.assertIn('DUPLICATE_JSON_FIELD_REVIEW_REQUIRED',result)
   self.assertIn('PRIVATE_JWK_REVIEW_REQUIRED',result)
   self.assertNotIn('SENSITIVE_TEST_CANARY',json.dumps(result))
 def test_solana_keypair_array(self):
  seed=self.key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption());public=self.key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
  self.assertIn('KEYPAIR_SHAPED_ARRAY_REVIEW_REQUIRED',m.inspect_encoded(json.dumps(list(seed+public)).encode()))
  self.assertNotIn('VALID_SOLANA_KEYPAIR_ARRAY_REVIEW_REQUIRED',m.inspect_encoded(json.dumps([0]*64).encode()))
 def test_wif_checksum(self):
  raw=b'\x80'+bytes(range(32))+b'\x01';raw+=hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4];n=int.from_bytes(raw,'big');token=b'';alphabet=b'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
  while n:n,r=divmod(n,58);token=alphabet[r:r+1]+token
  self.assertTrue(m.wif_valid(token));self.assertIn('CHECKSUM_VALID_WIF_REVIEW_REQUIRED',m.inspect_encoded(token));self.assertFalse(m.wif_valid(token[:-1]+b'1'))
 def test_naming_and_redaction(self):
  for data in (b'PRIVATE_KEY=SYNTHETIC_SECRET_123456789',b'{"encryptedPrivateKey":"SYNTHETIC_SECRET_123456789"}'):
   result=m.inspect_encoded(data);self.assertTrue(result);self.assertNotIn('SYNTHETIC_SECRET',json.dumps(result))
 def test_bip39_checksum_and_redaction(self):
  phrase=(b'abandon '*11)+b'about'
  self.assertTrue(m.mnemonic_valid(phrase));self.assertFalse(m.mnemonic_valid(b'abandon '*12))
  result=m.inspect_encoded(b'"'+phrase+b'"');self.assertIn('CHECKSUM_VALID_BIP39_REVIEW_REQUIRED',result);self.assertNotIn(phrase.decode(),json.dumps(result))
 def test_budget_reports_incomplete(self):
  self.assertIn('ENCODING_SCAN_LIMIT_REACHED',m.inspect_encoded(base64.b64encode(self.pem),max_candidates=0))
 def test_json_recursion_limit_is_reported_as_incomplete(self):
  raw=b'['*2000+b'{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}'+b']'*2000
  result=m.inspect_encoded(raw)
  self.assertIn('JSON_STRUCTURAL_SCAN_LIMIT_REACHED',result)
  self.assertNotIn('SENSITIVE_TEST_CANARY',json.dumps(result))
 def test_oversized_json_structure_is_reported_as_incomplete(self):
  raw=b'{"public":"'+b' '*1048576+b'"}'
  self.assertIn('JSON_STRUCTURAL_SCAN_LIMIT_REACHED',m.inspect_encoded(raw))
 def test_json_depth_bound_ignores_brackets_inside_strings(self):
  self.assertEqual(m.inspect_encoded(json.dumps({'text':'['*2000+'"'+']'*2000}).encode()),[])
 def test_explicit_larger_json_pass_retains_private_key_detection(self):
  raw=b'{"padding":"'+b' '*1048576+b'","key":{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}}'
  result=m.inspect_encoded(raw,max_json_bytes=2*1024*1024)
  self.assertNotIn('JSON_STRUCTURAL_SCAN_LIMIT_REACHED',result)
  self.assertIn('PRIVATE_JWK_REVIEW_REQUIRED',result)
  self.assertNotIn('SENSITIVE_TEST_CANARY',json.dumps(result))
 def test_json_scan_override_cannot_be_unbounded(self):
  for value in (0,-1,8*1024*1024+1,True,None):
   with self.assertRaisesRegex(ValueError,'BOUNDED_JSON_SCAN_SIZE_REQUIRED'):
    m.inspect_encoded(b'{}',max_json_bytes=value)
   with self.assertRaisesRegex(ValueError,'BOUNDED_JSON_SCAN_NODES_REQUIRED'):
    m.inspect_encoded(b'{}',max_json_nodes=value if value!=8*1024*1024+1 else 100001)
 def test_explicit_node_budget_retains_private_key_detection(self):
  raw=json.dumps([0]*10000+[{'kty':'OKP','d':'SENSITIVE_TEST_CANARY'}]).encode()
  self.assertIn('JSON_STRUCTURAL_SCAN_LIMIT_REACHED',m.inspect_encoded(raw))
  result=m.inspect_encoded(raw,max_json_nodes=20000)
  self.assertNotIn('JSON_STRUCTURAL_SCAN_LIMIT_REACHED',result)
  self.assertIn('PRIVATE_JWK_REVIEW_REQUIRED',result)
if __name__=='__main__':unittest.main()
