"""I_Mortal key-free envelope input handling; not native signing acceptance."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.native_session_envelope import recipient_key,seal_session_token
class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class Poison:
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError()
            def __eq__(self,other):seen.append('eq');raise AssertionError()
        self.poison=Poison()
    def seal(self,**changes):
        args=dict(token=bytearray(32),request={},device_spki=b'public-invalid',device_signature=bytes(64),authorize=lambda:self.touched.append('authorize'),clock=lambda:self.touched.append('clock'))
        args.update(changes)
        with self.assertRaisesRegex(CustodyDenied,'NATIVE_SESSION_SEAL_DENIED'):seal_session_token(**args)
        self.assertEqual(self.touched,[])
    def test_active_request_never_copied(self):self.seal(request=self.poison)
    def test_active_spki_rejected_before_authorization(self):self.seal(device_spki=self.poison)
    def test_active_signature_rejected_before_authorization(self):self.seal(device_signature=self.poison)
    def test_invalid_token_rejected_before_authorization(self):self.seal(token=b'not-a-token')
    def test_oversized_public_key_rejected_before_authorization(self):self.seal(device_spki=bytes(257))
    def test_recipient_active_protocol_rejected_without_comparison(self):
        with self.assertRaises(CustodyDenied):recipient_key({'protocol':self.poison},now=0)
        self.assertEqual(self.touched,[])
if __name__=='__main__':unittest.main()
