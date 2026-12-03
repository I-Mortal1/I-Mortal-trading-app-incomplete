"""Portable public challenge vectors; not authority enrollment or native client acceptance."""
import hashlib,importlib.util,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('reference',Path(__file__).with_name('receiver_challenge_vectors.py'));v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
class Tests(unittest.TestCase):
 def test_public_golden(self):
  raw=v.encode(v.fixture_context());self.assertEqual(len(raw),664);self.assertEqual(hashlib.sha256(raw).hexdigest(),'392ea812b4be86d8f98452daa34ee7b4768e13efdcf67b2416a64cc430f7bd3e');self.assertFalse(v.inspect(raw)['authorized'])
 def test_actual_c_packet_matches_independent_reference(self):
  root=Path(__file__).resolve().parents[2];raw=(root/'artifacts/receiver-exchange-20261102/public-challenge.bin').read_bytes();result=v.inspect(raw);self.assertEqual(result['bytes'],664);self.assertFalse(result['authority_enrolled']);self.assertTrue(result['fingerprints_are_unverified'])
 def test_all_truncations_and_surplus_fail(self):
  raw=v.encode(v.fixture_context())
  for size in range(664):
   with self.subTest(size=size),self.assertRaises(ValueError):v.inspect(raw[:size])
  with self.assertRaises(ValueError):v.inspect(raw+b'0')
 def test_context_tampering_breaks_record_bindings(self):
  raw=v.encode(v.fixture_context())
  for index in [0,15,16,48,80,112,144,176,208,224,256]:
   changed=bytearray(raw);changed[index]^=1
   with self.subTest(index=index),self.assertRaises(ValueError):v.inspect(bytes(changed))
 def test_wrong_roles_versions_digests_and_duplicate_fingerprints_fail(self):
  raw=v.encode(v.fixture_context())
  for index in [288,299,404,476,487,592]:
   changed=bytearray(raw);changed[index]^=1
   with self.subTest(index=index),self.assertRaises(ValueError):v.inspect(bytes(changed))
  changed=bytearray(raw);changed[300:308]=bytes(8)
  with self.assertRaises(ValueError):v.inspect(bytes(changed))
  changed=bytearray(raw);changed[496:528]=changed[308:340]
  with self.assertRaises(ValueError):v.inspect(bytes(changed))
if __name__=='__main__':unittest.main()
