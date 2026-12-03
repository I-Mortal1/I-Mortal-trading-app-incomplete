"""I_Mortal scope isolation fixtures; verification mocked, no keys/signing/network."""
import unittest,threading
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient,_checkpoint_exchange
from base64 import urlsafe_b64encode
def b64(value):return urlsafe_b64encode(value).decode().rstrip("=")

STREAM='a'*64
HEAD={'sequence':1,'head':'b'*64}
NEXT={'sequence':2,'head':'c'*64}

class PublicVerifierFixture:
    def __init__(self):self.calls=0
    def verify(self,*args):self.calls+=1

class MutableCheckpointFixture(SignedCheckpointClient):
    """Test-only mutation adapter for deeper guards; never a production client."""
    __slots__=()
    __setattr__=object.__setattr__
    __delattr__=object.__delattr__

class Tests(unittest.TestCase):
    def client(self,mutate=None,result=None):
        class Transport:
            def exchange(_,request):
                if mutate:mutate(request)
                payload={'protocol':'imortal-checkpoint-receipt-v1',
                    **{key:request[key] for key in ('operation','stream','nonce')},
                    'request_digest':digest(request),'issued_at':1000,'expires_at':1010,
                    'result':dict(HEAD) if result is None else result}
                return {'payload':payload,'signature':b64(bytes(64))}
        # Isolated scope-check fixture only: never constructs an approving signer
        # or changes a production key/profile. Real cryptography is not qualified.
        client=object.__new__(MutableCheckpointFixture)
        client.transport=Transport();client.key=PublicVerifierFixture();client.clock=lambda:1001
        client._slots=threading.BoundedSemaphore(1)
        client._retired=threading.Event()
        client._ports=(_checkpoint_exchange(client.transport),client.key.verify)
        return client
    def test_unchanged_read_preserved(self):
        client=self.client();self.assertEqual(client.read(STREAM),HEAD)
        self.assertEqual(client.key.calls,1)
    def test_unchanged_compare_and_swap_preserved(self):
        self.assertTrue(self.client(result=True).compare_and_swap(STREAM,HEAD,NEXT))
    def test_transport_cannot_replace_expected_top_level_scope(self):
        for field,value in (('stream','d'*64),('nonce','e'*64),('operation','cas'),('protocol','unreviewed-protocol')):
            with self.subTest(field=field):
                client=self.client(lambda request:request.__setitem__(field,value))
                with self.assertRaises(CustodyDenied):client.read(STREAM)
    def test_transport_cannot_replace_expected_nested_cas_state(self):
        for field in ('expected','next'):
            with self.subTest(field=field):
                client=self.client(lambda request:request[field].__setitem__('head','f'*64),result=True)
                with self.assertRaises(CustodyDenied):client.compare_and_swap(STREAM,HEAD,NEXT)
        self.assertEqual(HEAD,{'sequence':1,'head':'b'*64})
        self.assertEqual(NEXT,{'sequence':2,'head':'c'*64})
    def test_late_caller_mutation_does_not_replace_captured_cas_state(self):
        expected=dict(HEAD);next_head=dict(NEXT)
        def mutate_caller(_):expected['head']='f'*64;next_head['sequence']=99
        self.assertTrue(self.client(mutate_caller,result=True).compare_and_swap(STREAM,expected,next_head))

if __name__=='__main__':unittest.main()
