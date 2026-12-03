import importlib.util,struct,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('v',Path(__file__).with_name('receiver_control_vectors.py'));v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
class Tests(unittest.TestCase):
 def test_actual_c_vector_matches_independent_reference(self):
  raw=(Path(__file__).resolve().parents[2]/'artifacts/receiver-control-20261102/public-control.bin').read_bytes();q,r=v.fixture();self.assertEqual(raw,q+r);self.assertFalse(v.inspect(r,q)['authority_verified'])
 def test_closed_operations_and_sequences(self):
  for op in range(1,5):self.assertEqual(len(v.request(op,256)),96)
  for op,seq in [(0,1),(5,1),(1,0),(1,257)]:
   with self.assertRaises(ValueError):v.request(op,seq)
 def test_all_truncations_and_extra_bytes_deny(self):
  q,r=v.fixture()
  for n in range(1112):
   with self.assertRaises(ValueError):v.inspect(r[:n],q)
  with self.assertRaises(ValueError):v.inspect(r+b'0',q)
  for n in range(96):
   with self.assertRaises(ValueError):v.inspect(r,q[:n])
 def test_tampered_headers_context_and_padding_deny(self):
  q,r=v.fixture()
  for index in [0,11,15,19,20,32,64,80,100,1111]:
   changed=bytearray(r);changed[index]^=1
   with self.assertRaises(ValueError):v.inspect(bytes(changed),q)
 def test_maximum_public_ids_are_bounded_ascii(self):
  q,r=v.fixture();changed=bytearray(r)
  for i in range(4):start=80+i*258;changed[start:start+2]=struct.pack('>H',256);changed[start+2:start+258]=b'x'*256
  self.assertEqual([len(x) for x in v.inspect(bytes(changed),q)['public_ids']],[256]*4);changed[82]=255
  with self.assertRaises(ValueError):v.inspect(bytes(changed),q)
 def test_release_has_no_identity_payload_or_expiry(self):
  q=v.request(4,1);_,r=v.fixture();changed=bytearray(1112);changed[:80]=r[:80];changed[8:16]=q[8:16];changed[24:32]=bytes(8)
  self.assertEqual(v.inspect(bytes(changed),q)['public_ids'],[]);changed[31]=1
  with self.assertRaises(ValueError):v.inspect(bytes(changed),q)
if __name__=='__main__':unittest.main()
