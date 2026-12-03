"""I_Mortal key-free typed-route configuration checks."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.egress import ProtectedEgressBroker as Broker
class Tests(unittest.TestCase):
    def policy(self,operations=None):return {'quote':{'origin':'https://api.example.invalid','operations':operations if operations is not None else frozenset({('POST','/quote')}),'policy_digest':'a'*64}}
    def test_default_has_no_routes(self):self.assertEqual(Broker().routes,{})
    def test_operations_containers_preserved_and_detached(self):
        for operations in ([['POST','/quote']],(('POST','/quote'),),{('POST','/quote')},frozenset({('POST','/quote')})):
            routes=self.policy(operations);out=Broker(routes=routes).routes
            self.assertEqual(out,routes);self.assertIs(type(out['quote']['operations']),type(operations))
            routes['quote']['origin']='https://other.invalid';self.assertEqual(out['quote']['origin'],'https://api.example.invalid')
    def test_nested_list_pairs_detach(self):
        routes=self.policy([['POST','/quote']]);out=Broker(routes=routes).routes
        routes['quote']['operations'][0][1]='/changed';self.assertEqual(out['quote']['operations'][0][1],'/quote')
    def test_active_route_has_no_truthiness_or_copy_hook(self):
        touched=[]
        class Poison:
            def __bool__(self):touched.append('bool');raise AssertionError()
            def __deepcopy__(self,memo):touched.append('copy');raise AssertionError()
        with self.assertRaises(CustodyDenied):Broker(routes=Poison())
        routes=self.policy();routes['quote']['operations']=Poison()
        with self.assertRaises(CustodyDenied):Broker(routes=routes)
        self.assertEqual(touched,[])
    def test_unknown_fields_denied(self):
        routes=self.policy();routes['quote']['credential_resolver']='untrusted'
        with self.assertRaises(CustodyDenied):Broker(routes=routes)
    def test_active_method_not_hashed_or_compared(self):
        class Poison:
            def __eq__(self,other):raise AssertionError()
        with self.assertRaises(CustodyDenied):Broker(routes=self.policy([[Poison(),'/quote']]))
    def test_route_count_and_operations_are_bounded(self):
        with self.assertRaises(CustodyDenied):Broker(routes={str(i):self.policy()['quote'] for i in range(129)})
        with self.assertRaises(CustodyDenied):Broker(routes=self.policy([('POST','/quote')]*129))
    def test_classification_container_preserved(self):
        routes=self.policy();routes['quote']['classifications']=('public-market','private-user');routes['quote']['inspection_kind']='site'
        self.assertEqual(Broker(routes=routes).routes,routes)
if __name__=='__main__':unittest.main()
