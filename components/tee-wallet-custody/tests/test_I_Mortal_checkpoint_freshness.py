"""I_Mortal key-free checkpoint attempt timing; verifier mocked, no signing/I/O."""
import unittest
from unittest.mock import Mock,patch
from imortal_custody.common import CustodyDenied
import test_I_Mortal_checkpoint_request_binding as binding

class Tests(unittest.TestCase):
    def client(self):return binding.Tests().client()
    def fence(self,values):return patch('imortal_custody.checkpoint.time.monotonic_ns',side_effect=values)
    def test_just_under_deadline_preserves_read(self):
        with self.fence([0,0,4_999_999_999,4_999_999_999]):
            self.assertEqual(self.client().read(binding.STREAM),binding.HEAD)
    def test_exact_deadline_after_transport_denied_before_verifier(self):
        client=self.client()
        with self.fence([0,0,5_000_000_000]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)
        self.assertEqual(client.key.calls,0)
    def test_verification_delay_included(self):
        client=self.client()
        with self.fence([0,0,1,5_000_000_000]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)
        self.assertEqual(client.key.calls,1)
    def test_monotonic_rollback_above_initial_anchor_denied(self):
        client=self.client()
        with self.fence([10,12,11]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)
        self.assertEqual(client.key.calls,0)
    def test_wall_rollback_denied_after_verification(self):
        client=self.client();client.clock=Mock(side_effect=[1001,1000])
        with self.fence([0,0,1,2]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)
        self.assertEqual(client.key.calls,1)
    def test_wall_jump_cannot_refresh_an_old_attempt(self):
        client=self.client();client.clock=Mock(side_effect=[1001,1007]);exchange=client.transport.exchange
        def fresh_receipt(request):
            wire=exchange(request);wire['payload'].update(issued_at=1007,expires_at=1017);return wire
        client.transport.exchange=fresh_receipt
        with self.fence([0,0,1,2]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)
    def test_invalid_initial_wall_clock_denied_before_transport(self):
        for value in (True,-1,1.5,'1001',2**63):
            client=self.client();client.clock=lambda:value;client.transport.exchange=Mock()
            with self.subTest(value=value),self.fence([0]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)
            client.transport.exchange.assert_not_called()
    def test_invalid_initial_monotonic_clock_denied(self):
        for value in (True,-1,1.5,'0'):
            client=self.client();client.transport.exchange=Mock()
            with self.subTest(value=value),self.fence([value]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)
            client.transport.exchange.assert_not_called()
    def test_initial_clock_latency_denied_before_transport(self):
        client=self.client();client.transport.exchange=Mock()
        with self.fence([0,5_000_000_000]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)
        client.transport.exchange.assert_not_called()
    def test_request_construction_is_included_in_deadline(self):
        elapsed=[0];client=self.client();client.transport.exchange=Mock()
        def nonce(_):elapsed[0]=5_000_000_000;return '1'*64
        with patch('imortal_custody.checkpoint.time.monotonic_ns',side_effect=lambda:elapsed[0]),patch('imortal_custody.checkpoint.secrets.token_hex',side_effect=nonce),self.assertRaises(CustodyDenied):
            client.read(binding.STREAM)
        client.transport.exchange.assert_not_called()
    def test_receipt_expiry_and_age_checks_preserved(self):
        for fields in ({'expires_at':1001},{'issued_at':1002},{'issued_at':995},{'expires_at':1016}):
            client=self.client();exchange=client.transport.exchange
            def altered(request):
                wire=exchange(request);wire['payload'].update(fields);return wire
            client.transport.exchange=altered
            with self.subTest(fields=fields),self.fence([0,0,1,2]),self.assertRaises(CustodyDenied):client.read(binding.STREAM)

if __name__=='__main__':unittest.main()
