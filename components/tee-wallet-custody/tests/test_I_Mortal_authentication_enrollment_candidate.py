"""I_Mortal public P-256 base-point fixtures; no private material or signing."""
import base64,hashlib,json,unittest
from imortal_custody.authentication_enrollment_candidate import parse_authentication_enrollment_candidate as parse
from imortal_custody.common import CustodyDenied

SPKI=bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004'
 '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
 '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5')
BASE=dict(account='account_1',authentication_fingerprint=hashlib.sha256(SPKI).hexdigest(),authority_epoch='1',
 device='device_1',key_version='auth_1',original_fingerprint='1'*64,protocol='imortal-authentication-enrollment-v2',
 public_spki=base64.urlsafe_b64encode(SPKI).rstrip(b'=').decode(),role='account_authentication',
 scope='treasury/tenant_1/account_1/account_authentication/device_1/auth_1',tenant='tenant_1')
wire=lambda value:json.dumps(value,sort_keys=True,separators=(',',':')).encode()

class Tests(unittest.TestCase):
 def deny(self,raw):
  with self.assertRaisesRegex(CustodyDenied,'^AUTHENTICATION_ENROLLMENT_INVALID$'):parse(raw)
 def test_public_candidate_is_explicitly_unverified_and_immutable(self):
  result=parse(wire(BASE));self.assertEqual(result.kind,'unverified-authentication-enrollment-candidate')
  with self.assertRaises(TypeError):result.record['role']='agent_trade'
 def test_only_bounded_exact_bytes(self):
  for raw in (None,bytearray(wire(BASE)),memoryview(wire(BASE)),b'',b'x'*4097):self.deny(raw)
 def test_canonical_wire_and_exact_fields(self):
  raw=wire(BASE)
  for altered in (b' '+raw,raw+b'\n',b'\xef\xbb\xbf'+raw,b'{"account":"other",'+raw[1:],wire({**BASE,'hardwareVerified':True}),wire({k:v for k,v in BASE.items() if k!='device'})):self.deny(altered)
 def test_original_key_reuse_and_legacy_role_deny(self):
  for change in ({'original_fingerprint':'0'*64},{'original_fingerprint':BASE['authentication_fingerprint']},{'role':'device_approval'},{'protocol':'imortal-authentication-key-record-v1'}):self.deny(wire({**BASE,**change}))
 def test_exact_scopes_and_identifiers(self):
  for change in ({'device':'other'},{'scope':'treasury/**'},{'tenant':'../other'},{'account':'account_1\n'}):self.deny(wire({**BASE,**change}))
 def test_canonical_epoch_bounds(self):
  for epoch in ('0','01','-1','1e3','1\n','9007199254740992',1,True):self.deny(wire({**BASE,'authority_epoch':epoch}))
  parse(wire({**BASE,'authority_epoch':'9007199254740991'}))
 def test_bad_key_or_digest_deny(self):
  for change in ({'public_spki':BASE['public_spki']+'='},{'authentication_fingerprint':'2'*64},{'public_spki':'A'*122}):self.deny(wire({**BASE,**change}))
 def test_off_curve_point_denies_even_matching_hash(self):
  bad=SPKI[:27]+b'\x00'*64
  self.deny(wire({**BASE,'public_spki':base64.urlsafe_b64encode(bad).rstrip(b'=').decode(),'authentication_fingerprint':hashlib.sha256(bad).hexdigest()}))

if __name__=='__main__':unittest.main()
