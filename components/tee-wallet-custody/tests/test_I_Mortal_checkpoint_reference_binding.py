"""I_Mortal per-attempt reference isolation; mocked verifier, no signing/network."""
import unittest
from unittest.mock import Mock
from imortal_custody.common import CustodyDenied
import test_I_Mortal_checkpoint_request_binding as binding

class Tests(unittest.TestCase):
    def client(self):return binding.Tests().client()
    def test_transport_cannot_replace_verifier_or_clock_reference(self):
        for field in ('key','clock','transport'):
            with self.subTest(field=field):
                client=self.client();original=getattr(client,field);exchange=client.transport.exchange
                replacement=Mock()
                def changed(request):
                    wire=exchange(request);setattr(client,field,replacement);return wire
                client.transport.exchange=changed
                with self.assertRaises(CustodyDenied):client.read(binding.STREAM)
                replacement.assert_not_called();replacement.verify.assert_not_called();replacement.exchange.assert_not_called()
                setattr(client,field,original);client.transport.exchange=exchange
                self.assertEqual(client.read(binding.STREAM),binding.HEAD)
    def test_initial_clock_cannot_redirect_transport(self):
        client=self.client();replacement=Mock();original_exchange=Mock()
        client.transport.exchange=original_exchange
        def clock():client.transport=replacement;return 1001
        client.clock=clock
        with self.assertRaises(CustodyDenied):client.read(binding.STREAM)
        replacement.exchange.assert_not_called();original_exchange.assert_not_called()
    def test_verifier_cannot_replace_final_clock(self):
        client=self.client();replacement=Mock()
        def verify(*_):client.clock=replacement
        client.key.verify=verify
        with self.assertRaises(CustodyDenied):client.read(binding.STREAM)
        replacement.assert_not_called()
    def test_final_clock_reference_change_denied(self):
        client=self.client();calls=[0]
        def clock():
            calls[0]+=1
            if calls[0]==2:client.key=Mock()
            return 1001
        client.clock=clock
        with self.assertRaises(CustodyDenied):client.read(binding.STREAM)
        self.assertEqual(calls[0],2)
    def test_bound_verifier_callable_cannot_be_replaced_during_exchange(self):
        client=self.client();original=client.key;exchange=client.transport.exchange;replacement=Mock()
        def changed(request):
            wire=exchange(request);client.key.verify=replacement;return wire
        client.transport.exchange=changed
        self.assertEqual(client.read(binding.STREAM),binding.HEAD)
        replacement.assert_not_called();self.assertEqual(original.calls,1)

if __name__=='__main__':unittest.main()
