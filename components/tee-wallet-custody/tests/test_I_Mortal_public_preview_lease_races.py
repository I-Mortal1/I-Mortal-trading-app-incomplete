"""I_Mortal deterministic callback/thread races; public data and no sockets."""
from pathlib import Path
import sys,threading,hashlib,unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'components/public-ui-preview'))
from preview_adapter import PublicPreviewAdapter
from preview_http import PublicPreviewHttp
from preview_transport import PublicPreviewTransport,MAX_CONNECTIONS
from preview_connection import PublicPreviewConnection
RAW=b'GET / HTTP/1.1\r\nHost: localhost:8765\r\n\r\n'
class LeaseRaces(unittest.TestCase):
    def setUp(self):
        data=b'public';self.http=PublicPreviewHttp(PublicPreviewAdapter((('index.html',6,hashlib.sha256(data).hexdigest(),data),)),'localhost:8765')
    def test_reentrant_construction_cannot_exceed_reserved_capacity(self):
        nested=[];budget=MAX_CONNECTIONS+2
        def clock():
            nonlocal budget
            if budget:budget-=1;nested.append(pool.accept())
            return 0.0
        pool=PublicPreviewTransport(self.http,clock=clock);root=pool.accept()
        self.assertIsNotNone(root);self.assertEqual(pool.reserved_count,MAX_CONNECTIONS);self.assertEqual(1+sum(t is not None for t in nested),MAX_CONNECTIONS)
    def test_shutdown_during_constructor_prevents_publication(self):
        def clock():pool.shutdown();return 0.0
        pool=PublicPreviewTransport(self.http,clock=clock);self.assertIsNone(pool.accept());self.assertEqual(pool.reserved_count,0)
    def test_reap_snapshot_tolerates_reentrant_release(self):
        armed=False;target=None
        def clock():
            nonlocal armed
            if armed:armed=False;pool.cancel(target);pool.release_after_close(target)
            return 0.0
        pool=PublicPreviewTransport(self.http,clock=clock);first=pool.accept();target=pool.accept();armed=True;pool.reap()
        self.assertEqual(pool.state(target),'closed');self.assertEqual(pool.state(first),'receiving');self.assertEqual(pool.reserved_count,1)
    def test_other_thread_cancel_signals_before_handler_returns(self):
        pool=PublicPreviewTransport(self.http,clock=lambda:0.0);token=pool.accept();entered=threading.Event();release=threading.Event();original=PublicPreviewHttp.respond_request
        def blocked(http,raw):
            entered.set()
            if not release.wait(2):raise AssertionError('fixture timeout')
            return original(http,raw)
        with patch('preview_connection.PublicPreviewHttp.respond_request',blocked),ThreadPoolExecutor(max_workers=2) as executor:
            receive=executor.submit(pool.receive,token,RAW);self.assertTrue(entered.wait(2));cancel=executor.submit(pool.cancel,token)
            try:self.assertTrue(token.cancelled.wait(2))
            finally:release.set()
            self.assertFalse(receive.result(2));self.assertTrue(cancel.result(2))
        self.assertEqual(pool.state(token),'closing')
    def test_cancel_inside_clock_blocks_adapter_before_dispatch(self):
        armed=False
        def clock():
            if armed:connection.close()
            return 0.0
        connection=PublicPreviewConnection(self.http,clock=clock);armed=True
        with patch('preview_connection.PublicPreviewHttp.respond_request') as adapter:
            self.assertIsNone(connection.receive(RAW));adapter.assert_not_called()
    def test_shared_cancel_signal_type_and_pre_cancelled_rejected(self):
        signal=threading.Event();signal.set()
        for value in [object(),signal]:
            with self.assertRaises(ValueError):PublicPreviewConnection(self.http,clock=lambda:0.0,cancel_event=value)
if __name__=='__main__':unittest.main(verbosity=2)
