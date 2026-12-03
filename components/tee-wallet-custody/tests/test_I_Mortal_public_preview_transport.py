"""I_Mortal admission/write lease tests; public bytes, no sockets/files/keys."""
from pathlib import Path
import sys,hashlib,unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'components/public-ui-preview'))
from preview_adapter import PublicPreviewAdapter
from preview_http import PublicPreviewHttp
from preview_transport import PublicPreviewTransport,PublicWriteBatch,MAX_CONNECTIONS,MAX_WRITE
RAW=b'GET / HTTP/1.1\r\nHost: localhost:8765\r\n\r\n'
class Clock:
    now=0.0
    def __call__(self):return self.now
class PreviewTransportTests(unittest.TestCase):
    def setUp(self):
        data=b'x'*70000;self.http=PublicPreviewHttp(PublicPreviewAdapter((('index.html',len(data),hashlib.sha256(data).hexdigest(),data),)),'localhost:8765');self.clock=Clock();self.pool=PublicPreviewTransport(self.http,clock=self.clock)
    def writing(self):
        token=self.pool.accept();self.assertTrue(self.pool.receive(token,RAW));return token
    def test_capacity_and_closing_slots_not_automatically_reused(self):
        tokens=[self.pool.accept() for _ in range(MAX_CONNECTIONS)];self.assertIsNone(self.pool.accept());self.pool.cancel(tokens[0]);self.assertIsNone(self.pool.accept());self.assertTrue(self.pool.release_after_close(tokens[0]));self.assertIsNotNone(self.pool.accept())
    def test_slot_held_until_all_bytes_and_close_acknowledgement(self):
        token=self.writing()
        while self.pool.state(token)=='writing':
            batch=self.pool.next_write(token);self.assertTrue(self.pool.acknowledge(token,batch,len(batch.data)))
        self.assertEqual(self.pool.reserved_count,1);self.assertEqual(self.pool.state(token),'closing');self.assertTrue(self.pool.release_after_close(token));self.assertEqual(self.pool.reserved_count,0)
    def test_partial_writes_preserve_exact_offsets_and_bytes(self):
        token=self.writing();first=self.pool.next_write(token);self.assertLessEqual(len(first.data),MAX_WRITE);self.pool.acknowledge(token,first,7);second=self.pool.next_write(token);self.assertEqual(second.offset,7);self.assertEqual(second.data[:20],first.data[7:27])
    def test_retry_reuses_pending_batch_and_stale_ack_closes(self):
        token=self.writing();first=self.pool.next_write(token);self.assertIs(first,self.pool.next_write(token));self.pool.acknowledge(token,first,1);self.assertFalse(self.pool.acknowledge(token,first,1));self.assertEqual(self.pool.state(token),'closing')
    def test_invalid_write_counts_close_without_capacity_refund(self):
        for count in [True,0,-1,MAX_WRITE+1]:
            token=self.writing();batch=self.pool.next_write(token);self.assertFalse(self.pool.acknowledge(token,batch,count));self.assertEqual(self.pool.state(token),'closing');self.pool.release_after_close(token)
    def test_expiry_during_write_retires_but_retains_slot(self):
        token=self.writing();self.clock.now=5.0;self.assertIsNone(self.pool.next_write(token));self.assertEqual(self.pool.state(token),'closing');self.assertEqual(self.pool.reserved_count,1)
    def test_cancel_invalidates_outstanding_batch(self):
        token=self.writing();batch=self.pool.next_write(token);self.pool.cancel(token);self.assertFalse(self.pool.acknowledge(token,batch,1));self.assertIsNone(self.pool.next_write(token));self.assertEqual(self.pool.reserved_count,1)
    def test_second_receive_cannot_pipeline_after_response(self):
        token=self.writing();self.assertFalse(self.pool.receive(token,RAW));self.assertEqual(self.pool.state(token),'closing')
    def test_shutdown_retains_close_acknowledgement_and_denies_new_accepts(self):
        tokens=[self.pool.accept(),self.writing()];self.pool.shutdown();self.assertIsNone(self.pool.accept());self.assertEqual(self.pool.reserved_count,2)
        for token in tokens:self.assertEqual(self.pool.state(token),'closing');self.pool.release_after_close(token)
    def test_foreign_and_active_tokens_cannot_affect_lease(self):
        class Active:
            def __hash__(self):raise AssertionError('active token')
        token=self.pool.accept();other=PublicPreviewTransport(self.http,clock=self.clock);foreign=other.accept()
        for value in [Active(),foreign,object(),None]:self.assertFalse(self.pool.cancel(value))
        self.assertEqual(self.pool.state(token),'receiving')
    def test_released_token_cannot_acknowledge_new_generation(self):
        old=self.writing();batch=self.pool.next_write(old);self.pool.cancel(old);self.pool.release_after_close(old);new=self.pool.accept();self.assertFalse(self.pool.acknowledge(old,batch,1));self.assertEqual(self.pool.state(new),'receiving')
    def test_concurrent_accepts_do_not_exceed_capacity(self):
        with ThreadPoolExecutor(max_workers=16) as executor:tokens=list(executor.map(lambda _:self.pool.accept(),range(32)))
        self.assertEqual(sum(token is not None for token in tokens),MAX_CONNECTIONS);self.assertEqual(self.pool.reserved_count,MAX_CONNECTIONS)
    def test_cancellation_during_handler_does_not_publish_write_batch(self):
        token=self.pool.accept();original=PublicPreviewHttp.respond_request
        def cancel(http,raw):self.pool.cancel(token);return original(http,raw)
        with patch('preview_connection.PublicPreviewHttp.respond_request',cancel):self.assertFalse(self.pool.receive(token,RAW))
        self.assertEqual(self.pool.state(token),'closing');self.assertIsNone(self.pool.next_write(token))
    def test_active_lease_cannot_be_released_before_closing(self):
        token=self.pool.accept();self.assertFalse(self.pool.release_after_close(token));self.assertEqual(self.pool.reserved_count,1)
if __name__=='__main__':unittest.main(verbosity=2)
