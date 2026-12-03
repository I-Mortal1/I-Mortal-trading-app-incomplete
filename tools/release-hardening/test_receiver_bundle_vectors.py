"""Portable independent public bundle wire checks, never authentication."""
import hashlib,importlib.util,unittest
from pathlib import Path
s=importlib.util.spec_from_file_location('vectors',Path(__file__).with_name('receiver_bundle_vectors.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_golden_packet(self):
  raw=m.fixture();self.assertEqual(len(raw),264);self.assertEqual(hashlib.sha256(raw).hexdigest(),'37615c55be3d6d096cb4c9fc96d65ed602ef41c09163f0b5e9f42759ff5aa3ae')
 def test_decode_never_authorizes(self):
  value=m.decode(m.fixture());self.assertFalse(value['signature_verified']);self.assertFalse(value['authorized']);self.assertEqual([x['role'] for x in value['receipts']],[1,2])
 def test_all_truncations_and_extra_data_fail(self):
  raw=m.fixture()
  for size in range(264):
   with self.subTest(size=size),self.assertRaises(ValueError):m.decode(raw[:size])
  with self.assertRaises(ValueError):m.decode(raw+b'0')
 def test_wrong_role_magic_approval_and_tags_fail(self):
  raw=m.fixture()
  for index in [0,8,40,72,83,87,168,179]:
   data=bytearray(raw);data[index]^=1
   with self.subTest(index=index),self.assertRaises(ValueError):m.decode(bytes(data))
 def test_receipts_cannot_be_reordered(self):
  raw=m.fixture()
  with self.assertRaises(ValueError):m.decode(raw[:72]+raw[168:]+raw[72:168])
if __name__=='__main__':unittest.main()
