"""I_Mortal key-free egress object-hook exclusion; not OS network acceptance."""
import unittest
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.egress import ProtectedEgressBroker as Broker
from imortal_custody.https_egress import PinnedHttpsJsonTransport as Transport
class Tests(unittest.TestCase):
    def setUp(self):
        self.touched=[];seen=self.touched
        class Poison:
            def __getattribute__(self,name):
                if name.startswith('__'):return object.__getattribute__(self,name)
                seen.append(name);raise AssertionError()
            def __deepcopy__(self,memo):seen.append('copy');raise AssertionError()
            def __hash__(self):seen.append('hash');raise AssertionError()
        self.poison=Poison()
    def test_broker_execute_rejects_active_request_before_parent_callback(self):
        with self.assertRaises(CustodyDenied):Broker.execute(self.poison,request=self.poison,payload={},challenge={},root_receipt={},parent_authorize=lambda:self.touched.append('parent'))
        self.assertEqual(self.touched,[])
    def test_broker_execute_rejects_active_payload_before_parent_callback(self):
        with self.assertRaises(CustodyDenied):Broker.execute(self.poison,request={},payload=self.poison,challenge={},root_receipt={},parent_authorize=lambda:self.touched.append('parent'))
        self.assertEqual(self.touched,[])
    def test_broker_describe_rejects_active_route_before_lookup(self):
        with self.assertRaises(CustodyDenied):Broker.describe(self.poison,route=self.poison,method='POST',path='/quote',payload={},classification='public-market',subject_digest='a'*64)
        self.assertEqual(self.touched,[])
    def test_https_scope_rejects_active_request_before_route_access(self):
        with self.assertRaises(CustodyDenied):Transport._scope(self.poison,self.poison,{})
        self.assertEqual(self.touched,[])
    def test_https_exchange_rejects_active_payload_before_authorization(self):
        with self.assertRaises(CustodyDenied):Transport.exchange(self.poison,{},self.poison,authorize=lambda:self.touched.append('authorize'))
        self.assertEqual(self.touched,[])
    def test_finite_quote_payload_keeps_original_digest(self):
        broker=Broker(routes={'quote':{'origin':'https://api.example.invalid','operations':frozenset({('POST','/quote')}),'policy_digest':'b'*64}})
        payload={'amount':'100','slippageTolerance':0.5}
        plan=broker.describe(route='quote',method='POST',path='/quote',payload=payload,classification='public-market',subject_digest='a'*64)
        self.assertEqual(plan['payload_digest'],digest(payload))
if __name__=='__main__':unittest.main()
