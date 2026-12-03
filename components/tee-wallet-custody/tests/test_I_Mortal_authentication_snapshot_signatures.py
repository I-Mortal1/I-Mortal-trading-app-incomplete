"""I_Mortal public verification tests; positive protocol cases STUB verification."""
import hashlib,json,unittest
from unittest.mock import patch
from test_I_Mortal_authentication_enrollment_candidate import BASE,SPKI,wire
from test_I_Mortal_authentication_binding_review import STATE
from imortal_custody import authentication_snapshot_signatures as m
from imortal_custody.common import CustodyDenied

HEADER=SPKI[:27]
REGISTRY=HEADER+bytes.fromhex('7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978'
 '07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1')
TRUST=HEADER+bytes.fromhex('5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c'
 '8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032')
INVALID_SIGNATURE=('0'*63+'1')*2
digest=lambda b:hashlib.sha256(b).hexdigest()

def fixture(platform='windows',request_change=None,envelope_change=None):
 candidate=wire(BASE);snapshot=wire({**STATE,'platform':platform})
 request=wire(dict(audience='imortal-authentication-registry',authority_epoch='1',candidate_digest=digest(candidate),minimum_revision='1',
  nonce='6'*64,platform=platform,protocol='imortal-authentication-registry-request-v2',trust_epoch='1'))
 request=wire({**json.loads(request),**(request_change or {})})
 envelope=wire({**dict(expires_at='1010',issued_at='1000',protocol='imortal-authentication-registry-receipt-v2',registry_signature=INVALID_SIGNATURE,
  request_digest=digest(request),snapshot_digest=digest(snapshot),trust_signature=INVALID_SIGNATURE),**(envelope_change or {})})
 return [candidate,snapshot,envelope,request,REGISTRY,TRUST]

class Tests(unittest.TestCase):
 def setUp(self):
  self.clock=patch.object(m.time,'time',return_value=1000);self.clock.start();self.addCleanup(self.clock.stop)
 def deny(self,args):
  with self.assertRaisesRegex(CustodyDenied,'^AUTHENTICATION_SNAPSHOT_SIGNATURES_DENIED$'):m.check_authentication_snapshot_signatures(*args)
 def test_real_public_verification_rejects_invalid_signatures(self):self.deny(fixture())
 def test_protocol_only_stub_positive_for_each_platform_and_domain(self):
  for platform in ('windows','linux','android','ios','macos'):
   with patch.object(m,'_verify') as verify:
    result=m.check_authentication_snapshot_signatures(*fixture(platform))
    self.assertEqual(result.kind,'signature-checked-authentication-snapshot-not-enrollment-authority')
    self.assertEqual(verify.call_count,2)
    messages=[call.args[2] for call in verify.call_args_list]
    self.assertTrue(messages[0].startswith(b'I-MORTAL:AUTHENTICATION-REGISTRY:V2\n'))
    self.assertTrue(messages[1].startswith(b'I-MORTAL:AUTHENTICATION-REGISTRY-TRUST:V2\n'))
    self.assertEqual(messages[0].split(b'\n',1)[1],messages[1].split(b'\n',1)[1])
    with self.assertRaises(TypeError):result.request['nonce']='other'
 def test_either_authority_failure_denies(self):
  for results in ([ValueError()],[None,ValueError()]):
   with patch.object(m,'_verify',side_effect=results) as verify:
    self.deny(fixture());self.assertEqual(verify.call_count,len(results))
 def test_exact_request_context_before_verification(self):
  with patch.object(m,'_verify') as verify:
   for change in ({'audience':'other'},{'authority_epoch':'2'},{'minimum_revision':'2'},{'nonce':'0'*64},{'trust_epoch':'0'},
                  {'platform':'android'},{'candidate_digest':'0'*64}):self.deny(fixture(request_change=change))
   verify.assert_not_called()
 def test_expiry_and_context_digest_before_verification(self):
  with patch.object(m,'_verify') as verify:
   for change in ({'issued_at':'1001'},{'issued_at':'994'},{'expires_at':'1000'},{'expires_at':'1016'},
                  {'request_digest':'0'*64},{'snapshot_digest':'0'*64}):self.deny(fixture(envelope_change=change))
   verify.assert_not_called()
 def test_signature_encoding_and_scalar_bounds(self):
  with patch.object(m,'_verify') as verify:
   for signature in ('0'*128,'1',('0'*63+'1')+format(m._ORDER-1,'064x')):
    self.deny(fixture(envelope_change={'registry_signature':signature}))
   verify.assert_not_called()
 def test_authority_role_reuse_and_pin_aliases_deny(self):
  with patch.object(m,'_verify') as verify:
   for public in (REGISTRY,SPKI,b'public not a key'):
    args=fixture();args[5]=public;self.deny(args)
   verify.assert_not_called()
 def test_elapsed_budget_and_clock_rollback_deny_after_stub_checks(self):
  with patch.object(m,'_verify'):
   with patch.object(m.time,'monotonic',side_effect=[0,5]):self.deny(fixture())
   with patch.object(m.time,'time',side_effect=[1000,999]):self.deny(fixture())

if __name__=='__main__':unittest.main()
