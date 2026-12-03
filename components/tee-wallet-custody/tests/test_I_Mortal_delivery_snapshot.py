"""I_Mortal key-free delivery public-input checks."""
import unittest,base64,hashlib
from imortal_custody.common import CustodyDenied
from imortal_custody.session_delivery import ProtectedSessionDelivery as Delivery
class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class Poison:
            def __getattr__(self,name):seen.append(name);raise AssertionError()
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError()
        self.poison=Poison()
    def deny(self,fn,**kwargs):
        with self.assertRaises(CustodyDenied):fn(self.poison,**kwargs)
        self.assertEqual(self.touched,[])
    def test_slot_rejects_active_event(self):self.deny(Delivery.current_slot,subject={},session_event=self.poison)
    def test_seal_plan_rejects_active_request_before_clock(self):self.deny(Delivery.seal_plan,request=self.poison,intent_ref='a'*64)
    def test_seal_rejects_active_root_before_issuer(self):self.deny(Delivery.seal,issuer=self.poison,request={},device_signature=bytes(64),intent_ref='a'*64,challenge={},root_receipt=self.poison)
    def test_seal_rejects_active_signature(self):self.deny(Delivery.seal,issuer=self.poison,request={},device_signature=self.poison,intent_ref='a'*64,challenge={},root_receipt={})
    def test_ack_plan_rejects_invalid_ack_before_storage(self):self.deny(Delivery.ack_plan,subject={},request_digest='a'*64,envelope_digest='b'*64,acknowledgement=self.poison,intent_ref='c'*64)
    def test_acknowledge_rejects_active_challenge(self):self.deny(Delivery.acknowledge,subject={},request_digest='a'*64,envelope_digest='b'*64,acknowledgement='',intent_ref='c'*64,challenge=self.poison,root_receipt={})
    def test_require_acknowledged_rejects_active_event(self):self.deny(Delivery.require_acknowledged,subject={},session_event=self.poison)
    def test_ack_fingerprint_contract_unchanged(self):
        raw=bytes(range(32));self.assertEqual(Delivery._ack(base64.b64encode(raw).decode()),hashlib.sha256(raw).hexdigest())
if __name__=='__main__':unittest.main()
