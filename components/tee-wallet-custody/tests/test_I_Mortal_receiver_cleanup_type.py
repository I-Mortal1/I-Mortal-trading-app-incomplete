"""I_Mortal early-denial cleanup tests; no real sockets, keys or providers."""
import threading,unittest
from unittest.mock import Mock,patch
import imortal_custody.uniswap_input_receiver as module

class Tests(unittest.TestCase):
    def receiver(self):
        receiver=object.__new__(module.ProtectedUniswapInputReceiver)
        receiver._thread=threading.get_ident();receiver._methods=(None,None,Mock())
        return receiver
    def denied(self,receiver,value):
        with patch.object(module.ProtectedUniswapInputReceiver,'_profile',side_effect=ValueError('public denial')):
            with self.assertRaises(module.CustodyDenied) as caught:receiver.receive(connection=value,binding=None)
        self.assertEqual(str(caught.exception),'UNISWAP_INPUT_RECEPTION_DENIED_OR_UNCERTAIN')
    def test_unknown_close_never_called(self):
        receiver=self.receiver();value=Mock()
        self.denied(receiver,value);value.close.assert_not_called()
    def test_poison_attribute_never_read(self):
        touched=[]
        class Poison:
            def __getattribute__(self,name):touched.append(name);raise AssertionError('untrusted object lookup')
        self.denied(self.receiver(),Poison());self.assertEqual(touched,[])
    def test_subclass_close_never_called(self):
        calls=[]
        class Exact:
            def close(self):calls.append('exact')
        class Sub(Exact):
            def close(self):calls.append('untrusted')
        with patch.object(module.ssl,'SSLSocket',Exact):self.denied(self.receiver(),Sub())
        self.assertEqual(calls,[])
    def test_exact_owned_connection_cleanup_attempted(self):
        calls=[]
        class Exact:
            def close(self):calls.append('exact')
        with patch.object(module.ssl,'SSLSocket',Exact):self.denied(self.receiver(),Exact())
        self.assertEqual(calls,['exact'])
    def test_instance_close_override_not_executed(self):
        calls=[]
        class Exact:
            def close(self):calls.append('class')
        value=Exact();value.close=lambda:calls.append('override')
        with patch.object(module.ssl,'SSLSocket',Exact):self.denied(self.receiver(),value)
        self.assertEqual(calls,['class'])
    def test_abort_failure_does_not_invoke_unknown_object(self):
        receiver=self.receiver();receiver._methods[2].side_effect=RuntimeError('public abort failure')
        value=Mock();self.denied(receiver,value);value.close.assert_not_called()
    def test_owned_close_failure_keeps_safe_denial(self):
        class Exact:
            def close(self):raise RuntimeError('public close failure')
        with patch.object(module.ssl,'SSLSocket',Exact):self.denied(self.receiver(),Exact())

if __name__=='__main__':unittest.main()
