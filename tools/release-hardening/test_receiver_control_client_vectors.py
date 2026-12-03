"""Portable native client public projection checks, never peer authorization."""
import importlib.util,json,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('v',Path(__file__).with_name('receiver_control_vectors.py'));v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
class Tests(unittest.TestCase):
 def test_actual_client_projection_matches_independent_reference(self):
  root=Path(__file__).resolve().parents[2];data=(root/'artifacts/receiver-control-20261102/public-control.bin').read_bytes();decoded=json.loads((root/'artifacts/receiver-control-client-20261102/public-client-projection.json').read_text());self.assertEqual(decoded,v.inspect(data[96:],data[:96]))
 def test_projection_contains_no_capability_or_session_token(self):
  q,r=v.fixture();decoded=v.inspect(r,q);self.assertFalse(decoded['authority_verified']);self.assertFalse(decoded['native_capability_returned']);self.assertEqual(set(decoded),{'opcode','sequence','expires_ms','public_ids','authority_verified','native_capability_returned'})
 def test_context_or_sequence_replay_denied(self):
  q,r=v.fixture()
  for i in [15,16,48]:
   altered=bytearray(q);altered[i]^=1
   with self.assertRaises(ValueError):v.inspect(r,bytes(altered))
 def test_non_authentication_reply_cannot_smuggle_identity_fields(self):
  q=v.request(2,42);_,r=v.fixture();altered=bytearray(r);altered[8:16]=q[8:16]
  with self.assertRaises(ValueError):v.inspect(bytes(altered),q)
if __name__=='__main__':unittest.main()
