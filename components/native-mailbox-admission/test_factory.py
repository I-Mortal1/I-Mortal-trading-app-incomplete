"""I_Mortal factory denial/lifetime tests, not successful enrollment."""
from pathlib import Path
import importlib.util,sys,threading,unittest
from unittest.mock import patch,Mock
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'components/tee-wallet-custody'))
package='imortal_native_mailbox_factory_candidate'
spec=importlib.util.spec_from_file_location(package,Path(__file__).with_name('__init__.py'),submodule_search_locations=[str(Path(__file__).parent)])
p=importlib.util.module_from_spec(spec);sys.modules[package]=p;spec.loader.exec_module(p)
spec=importlib.util.spec_from_file_location(package+'.factory',Path(__file__).with_name('factory.py'))
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
class Poison:
    calls=0
    def __getattr__(self,name):Poison.calls+=1;raise AssertionError()
    def __deepcopy__(self,memo):Poison.calls+=1;raise AssertionError()
class Tests(unittest.TestCase):
    def shell(self):
        r=object.__new__(m.ProtectedNativeMailboxFactory);r._thread=threading.get_ident();r._attempted=False;r._stream_attempted=False;r._closed=False;r._active=None;return r
    def test_stream_foreign_channel_never_reads(self):
        r=self.shell();Poison.calls=0
        with patch.object(m.ProtectedNativeMailboxFactory,'_profile',return_value=None),patch.object(m.NativeTlsHandoff,'read_owned') as read,self.assertRaises(m.CustodyDenied):r.serve_stream(channel=Poison(),remaining=Poison())
        read.assert_not_called();self.assertFalse(r._stream_attempted);self.assertEqual(Poison.calls,0)
    def test_stream_foreign_worker_has_no_cleanup_authority(self):
        r=self.shell();r._thread=-1
        with self.assertRaises(m.CustodyDenied):r.serve_stream(channel=Poison(),remaining=Poison())
        self.assertFalse(r._closed);self.assertFalse(r._stream_attempted)
    def test_constructor_rejects_foreign_dependencies_without_hooks(self):
        Poison.calls=0
        args={k:Poison() for k in ('plans','authority','admission','inputs','channel_adapter','native_admission','route','quota_journal','private_egress','clock','daily_application_budget','max_parallel_sends')}
        with self.assertRaises(m.CustodyDenied):m.ProtectedNativeMailboxFactory(**args)
        self.assertEqual(Poison.calls,0)
    def test_ssl_callable_path_disabled(self):
        with self.assertRaises(m.CustodyDenied):self.shell()(connection=Poison())
    def test_ssl_peer_path_disabled(self):
        with self.assertRaises(m.CustodyDenied):self.shell()._peer(Poison())
    def test_foreign_channel_denied_without_read_or_close(self):
        Poison.calls=0;r=self.shell()
        # Denial seam only: not a constructed/accepted factory.
        with patch.object(m.ProtectedNativeMailboxFactory,'_profile',return_value=None),patch.object(m.NativeTlsHandoff,'read_owned') as read,patch.object(m.NativeTlsHandoff,'close') as close:
            with self.assertRaises(m.CustodyDenied):r.serve(channel=Poison(),binding=Poison(),remaining=Poison())
        read.assert_not_called();close.assert_not_called();self.assertFalse(r._attempted);self.assertEqual(Poison.calls,0)
    def test_foreign_worker_denied_without_cleanup(self):
        r=self.shell();r._thread=-1
        with self.assertRaises(m.CustodyDenied):r.serve(channel=None,binding={},remaining=lambda:60)
        with self.assertRaises(m.CustodyDenied):r.close()
        self.assertFalse(r._closed)
    def test_close_is_idempotent(self):
        r=self.shell();root=Mock();r._active=(root,None);r.close();r.close()
        root.abort.assert_called_once();self.assertIsNone(r._active);self.assertTrue(r._closed)
    def test_receiver_cleanup_failure_still_aborts_root(self):
        r=self.shell();root=Mock();receiver=object();r._active=(root,receiver)
        with patch.object(m.ProtectedNativeMailboxReceiver,'close',side_effect=ValueError('provider detail')),self.assertRaisesRegex(m.CustodyDenied,'^NATIVE_MAILBOX_FACTORY_CLEANUP_UNCERTAIN$'):r.close()
        root.abort.assert_called_once();self.assertTrue(r._closed);self.assertIsNone(r._active)
    def test_root_cleanup_error_is_fixed_diagnostic(self):
        r=self.shell();root=Mock();root.abort.side_effect=ValueError('provider detail');r._active=(root,None)
        with self.assertRaisesRegex(m.CustodyDenied,'^NATIVE_MAILBOX_FACTORY_CLEANUP_UNCERTAIN$'):r.close()
        r.close();root.abort.assert_called_once()
    def test_both_cleanup_failures_are_attempted_and_sanitized(self):
        r=self.shell();root=Mock();root.abort.side_effect=ValueError('root detail');r._active=(root,object())
        with patch.object(m.ProtectedNativeMailboxReceiver,'close',side_effect=ValueError('receiver detail')) as close,self.assertRaisesRegex(m.CustodyDenied,'^NATIVE_MAILBOX_FACTORY_CLEANUP_UNCERTAIN$'):r.close()
        close.assert_called_once();root.abort.assert_called_once();self.assertTrue(r._closed)
    def test_single_attempt_denial_before_channel_access(self):
        r=self.shell();r._attempted=True;Poison.calls=0
        with patch.object(m.ProtectedNativeMailboxFactory,'_profile',return_value=None),self.assertRaises(m.CustodyDenied):r.serve(channel=Poison(),binding=Poison(),remaining=Poison())
        self.assertEqual(Poison.calls,0)
    def test_malformed_public_request_never_dispatches(self):
        r=self.shell();r.adapter=SimpleNamespace(origin='https://operator.example',release='d'*64)
        r.authority=SimpleNamespace(_verifier=SimpleNamespace())
        with patch.object(m.ProtectedNativeMailboxFactory,'_profile',return_value=None),patch.object(m.ProtectedNativeMailboxFactory,'serve') as serve:
            with self.assertRaisesRegex(m.CustodyDenied,'^NATIVE_MAILBOX_PUBLIC_REQUEST_REJECTED$'):r.serve_request(channel=Poison(),request_frame=b'invalid',remaining=Poison())
        serve.assert_not_called();self.assertFalse(r._attempted)
    def test_owned_malformed_request_retires_factory_and_channel(self):
        r=self.shell();r.adapter=SimpleNamespace(origin='https://operator.example',release='d'*64)
        r.authority=SimpleNamespace(_verifier=SimpleNamespace())
        channel=object.__new__(m.NativeTlsHandoff) # No accepted handoff; malformed-frame denial seam only.
        with patch.object(m.ProtectedNativeMailboxFactory,'_profile',return_value=None),patch.object(m.NativeTlsHandoff,'close') as close,patch.object(m.ProtectedNativeMailboxFactory,'serve') as serve:
            with self.assertRaises(m.CustodyDenied):r.serve_request(channel=channel,request_frame=b'invalid',remaining=lambda:60)
            self.assertTrue(r._closed);self.assertTrue(r._attempted);close.assert_called_once_with(channel)
            with self.assertRaises(m.CustodyDenied):r.serve_request(channel=channel,request_frame=b'invalid',remaining=lambda:60)
            close.assert_called_once_with(channel);serve.assert_not_called()
    def test_malformed_request_cleanup_error_stays_fixed(self):
        r=self.shell();r.adapter=SimpleNamespace(origin='https://operator.example',release='d'*64)
        r.authority=SimpleNamespace(_verifier=SimpleNamespace());channel=object.__new__(m.NativeTlsHandoff)
        with patch.object(m.ProtectedNativeMailboxFactory,'_profile',return_value=None),patch.object(m.NativeTlsHandoff,'close',side_effect=ValueError('provider detail')):
            with self.assertRaisesRegex(m.CustodyDenied,'^NATIVE_MAILBOX_PUBLIC_REQUEST_REJECTED$'):r.serve_request(channel=channel,request_frame=b'invalid',remaining=lambda:60)
        self.assertTrue(r._closed);self.assertTrue(r._attempted)
if __name__=='__main__':unittest.main()
