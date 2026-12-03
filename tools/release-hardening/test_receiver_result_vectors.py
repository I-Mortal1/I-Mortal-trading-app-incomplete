"""Portable public result wire reference checks; never verify real authority."""
import hashlib,importlib.util,struct,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('v',Path(__file__).with_name('receiver_result_vectors.py'));v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
FPS=(bytes([10])*32,bytes([11])*32)
class Tests(unittest.TestCase):
 def test_public_golden_not_authority(self):
  wire=v.fixture();self.assertEqual(len(wire),520);self.assertEqual(hashlib.sha256(wire).hexdigest(),'cdacbf3e3e7f0ba0aeca8fcd0fbcab5ebb5e22a0c095580ef17e48418e1582ef');self.assertFalse(v.inspect(wire,FPS)['authorized'])
 def test_actual_c_public_result_matches_reference(self):
  root=Path(__file__).resolve().parents[2]/'artifacts/receiver-result-20261102';raw=(root/'public-result.bin').read_bytes();fps=(root/'public-profile-fingerprints.bin').read_bytes();self.assertEqual(len(fps),64);result=v.inspect(raw,(fps[:32],fps[32:]));self.assertFalse(result['signatures_verified']);self.assertFalse(result['durable_adoption_verified'])
 def test_every_truncation_and_extra_byte_fail(self):
  raw=v.fixture()
  for n in range(520):
   with self.subTest(n=n),self.assertRaises(ValueError):v.inspect(raw[:n],FPS)
  with self.assertRaises(ValueError):v.inspect(raw+b'0',FPS)
 def test_parent_context_and_commit_tampering_fail(self):
  raw=v.fixture()
  for index in [0,8,40,72,80,112,176,339,343,344,376,408]:
   changed=bytearray(raw);changed[index]^=1
   with self.subTest(index=index),self.assertRaises(ValueError):v.inspect(bytes(changed),FPS)
 def test_wrong_profiles_and_overlong_ack_fail(self):
  with self.assertRaises(ValueError):v.inspect(v.fixture(),(bytes([20])*32,FPS[1]))
  changed=bytearray(v.fixture());changed[448:456]=struct.pack('>Q',1011)
  with self.assertRaises(ValueError):v.inspect(bytes(changed),FPS)
if __name__=='__main__':unittest.main()
