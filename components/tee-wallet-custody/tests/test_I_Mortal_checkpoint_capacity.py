"""I_Mortal public capacity regression; verifier double is not authority."""
import threading,unittest
from unittest.mock import patch
from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient,_checkpoint_exchange
from imortal_custody.common import CustodyDenied
import test_I_Mortal_checkpoint_request_binding as binding

class Tests(unittest.TestCase):
    def client(self):return binding.Tests().client()
    def test_constructor_has_one_nonwaiting_local_slot(self):
        class Transport:
            def exchange(self,request):raise AssertionError('UNUSED_PUBLIC_TRANSPORT')
        client=SignedCheckpointClient(transport=Transport(),public_key=bytes(32),clock=lambda:1001)
        self.assertTrue(client._slots.acquire(False))
        try:self.assertFalse(client._slots.acquire(False))
        finally:client._slots.release()
    def test_busy_client_does_not_touch_clock_nonce_or_transport(self):
        client=self.client();client._slots.acquire();calls=[]
        client.clock=lambda:calls.append('clock')
        try:
            with patch('imortal_custody.I_Mortal_checkpoint_client.secrets.token_hex') as nonce,self.assertRaisesRegex(CustodyDenied,'CAPACITY_UNAVAILABLE'):
                client.read(binding.STREAM)
            nonce.assert_not_called();self.assertEqual(calls,[]);self.assertEqual(client.key.calls,0)
            self.assertFalse(client._retired.is_set())
        finally:client._slots.release()
    def test_process_saturation_does_not_leak_local_slot(self):
        client=self.client();pool=threading.BoundedSemaphore(1);pool.acquire()
        with patch.object(SignedCheckpointClient,'_process_slots',pool):
            with self.assertRaisesRegex(CustodyDenied,'CAPACITY_UNAVAILABLE'):client.read(binding.STREAM)
            self.assertFalse(client._retired.is_set());pool.release()
            self.assertEqual(client.read(binding.STREAM),binding.HEAD)
    def test_blocked_call_keeps_slot_until_actual_return(self):
        client=self.client();started=threading.Event();release=threading.Event();exchange=client.transport.exchange;out=[]
        def blocked(request):
            started.set()
            if not release.wait(5):raise ValueError('PUBLIC_FIXTURE_RELEASE_TIMEOUT')
            return exchange(request)
        client.transport.exchange=blocked
        # Explicitly enrolled fixture callback before the test starts, not a production repin API.
        client._ports=(_checkpoint_exchange(client.transport),client.key.verify)
        def worker():
            try:out.append(client.read(binding.STREAM))
            except Exception as error:out.append(type(error).__name__)
        thread=threading.Thread(target=worker)
        with patch('imortal_custody.I_Mortal_checkpoint_client.time.monotonic_ns',return_value=0):
            thread.start()
            try:
                self.assertTrue(started.wait(2))
                with self.assertRaisesRegex(CustodyDenied,'CAPACITY_UNAVAILABLE'):client.read(binding.STREAM)
                self.assertEqual(out,[])
            finally:release.set();thread.join(2)
            self.assertFalse(thread.is_alive());self.assertEqual(out,[binding.HEAD])
            self.assertEqual(client.read(binding.STREAM),binding.HEAD)
    def test_failures_release_permits_and_permanently_retire(self):
        for phase in ('clock','transport','verifier'):
            client=self.client();pool=threading.BoundedSemaphore(1)
            def fail(*args):raise ValueError('PUBLIC_FIXTURE_FAILURE')
            if phase=='clock':client.clock=fail
            elif phase=='transport':client.transport.exchange=fail
            else:client.key.verify=fail
            # Fixture pinning lets each failure reach its intended callback.
            client._ports=(_checkpoint_exchange(client.transport),client.key.verify)
            with self.subTest(phase=phase),patch.object(SignedCheckpointClient,'_process_slots',pool):
                with self.assertRaises(CustodyDenied):client.read(binding.STREAM)
                self.assertTrue(client._retired.is_set())
                self.assertTrue(client._slots.acquire(False));client._slots.release()
                self.assertTrue(pool.acquire(False));pool.release()
                with self.assertRaisesRegex(CustodyDenied,'CHECKPOINT_CLIENT_RETIRED'):client.read(binding.STREAM)
    def test_one_busy_client_does_not_consume_other_capacity(self):
        busy=self.client();busy._slots.acquire()
        try:
            with self.assertRaises(CustodyDenied):busy.read(binding.STREAM)
            self.assertEqual(self.client().read(binding.STREAM),binding.HEAD)
        finally:busy._slots.release()
    def test_process_bound_covers_multiple_clients(self):
        pool=threading.BoundedSemaphore(1);pool.acquire();first=self.client();second=self.client()
        with patch.object(SignedCheckpointClient,'_process_slots',pool):
            try:
                for client in (first,second):
                    with self.assertRaisesRegex(CustodyDenied,'CAPACITY_UNAVAILABLE'):client.read(binding.STREAM)
            finally:pool.release()
            self.assertEqual(first.read(binding.STREAM),binding.HEAD)
            self.assertEqual(second.read(binding.STREAM),binding.HEAD)

if __name__=='__main__':unittest.main()
