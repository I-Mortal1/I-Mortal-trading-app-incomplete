"""I_Mortal worker ownership/lifetime mechanics; no real journal admission."""
from pathlib import Path
import importlib.util,sys,threading,unittest,os,tempfile
from unittest.mock import patch,PropertyMock,Mock
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'components/tee-wallet-custody'))
package='imortal_native_mailbox_worker_candidate'
spec=importlib.util.spec_from_file_location(package,Path(__file__).with_name('__init__.py'),submodule_search_locations=[str(Path(__file__).parent)])
p=importlib.util.module_from_spec(spec);sys.modules[package]=p;spec.loader.exec_module(p)
spec=importlib.util.spec_from_file_location(package+'.worker',Path(__file__).with_name('worker.py'))
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
class Poison:
    calls=0
    def __getattr__(self,name):Poison.calls+=1;raise AssertionError()
class Tests(unittest.TestCase):
    def test_real_private_file_metadata_or_unsupported_platform_denial(self):
        if os.name!='posix':
            with self.assertRaises(m.CustodyDenied):m.ProtectedNativeMailboxWorkerJournals(paths={},streams={},anchors={})
            return
        with tempfile.TemporaryDirectory(prefix='I_Mortal-public-worker-files-') as directory:
            root=Path(directory).resolve();root.chmod(0o700)
            paths={role:root/(role+'.public') for role in m.ROLES}
            for path in paths.values():path.write_bytes(b'public metadata fixture');path.chmod(0o600)
            # Metadata-only anchor handles; methods must never be invoked here.
            class UnavailableAnchor:
                def read(self,*a,**k):raise AssertionError('no authority read in metadata test')
                def compare_and_swap(self,*a,**k):raise AssertionError('no authority write in metadata test')
            worker=m.ProtectedNativeMailboxWorkerJournals(paths=paths,
                streams={role:format(i+1,'064x') for i,role in enumerate(m.ROLES)},
                anchors={role:UnavailableAnchor() for role in m.ROLES})
            self.assertEqual(len(set(worker._files_current().values())),6)
            self.assertFalse(worker._journals);worker.close()
    def test_real_unsafe_file_metadata_or_unsupported_platform_denial(self):
        if os.name!='posix':
            with self.assertRaises(m.CustodyDenied):m.ProtectedNativeMailboxWorkerJournals(paths={},streams={},anchors={})
            return
        # Call only the inherited metadata validator, never SQLite or an anchor.
        with tempfile.TemporaryDirectory(prefix='I_Mortal-public-worker-reject-') as directory:
            root=Path(directory).resolve();root.chmod(0o700)
            paths={role:root/(role+'.public') for role in m.ROLES}
            for path in paths.values():path.write_bytes(b'public metadata fixture');path.chmod(0o600)
            worker=object.__new__(m.ProtectedNativeMailboxWorkerJournals);worker._paths=paths
            target=paths['plans']
            for mode in (0o644,0o660,0o666):
                with self.subTest(file_mode=oct(mode)):
                    target.chmod(mode)
                    with self.assertRaises(ValueError):worker._files_current()
                target.chmod(0o600)
            root.chmod(0o755)
            try:
                with self.assertRaises(ValueError):worker._files_current()
            finally:root.chmod(0o700)
            alias=root/'alias.public';alias.symlink_to(target);paths['plans']=alias
            with self.assertRaises(ValueError):worker._files_current()
            paths['plans']=target;alias.unlink()
            os.link(target,alias)
            with self.assertRaises(ValueError):worker._files_current()
            alias.unlink();paths['root']=target
            with self.assertRaises(ValueError):worker._files_current()
    def shell(self):
        w=object.__new__(m.ProtectedNativeMailboxWorkerJournals);w._thread=threading.get_ident();w._request_used=False;w._factory=None
        f=object.__new__(m.ProtectedNativeMailboxFactory);f._thread=w._thread
        return w,f,{role:object() for role in m.ROLES}
    def test_ssl_request_path_disabled(self):
        w,_,_=self.shell()
        with self.assertRaises(m.CustodyDenied):w.request(factory=Poison())
    def test_foreign_factory_never_invokes_hooks(self):
        w,_,_=self.shell();Poison.calls=0
        with patch.object(type(w),'_profile',return_value=None),self.assertRaises(m.CustodyDenied):w.serve_stream(factory=Poison(),channel=Poison(),remaining=Poison())
        self.assertEqual(Poison.calls,0);self.assertFalse(w._request_used)
    def test_consumed_worker_denies_before_factory_hooks(self):
        w,_,_=self.shell();w._request_used=True;Poison.calls=0
        with patch.object(type(w),'_profile',return_value=None),self.assertRaises(m.CustodyDenied):w.serve_stream(factory=Poison(),channel=Poison(),remaining=Poison())
        self.assertEqual(Poison.calls,0)
    def mechanics(self,w,journals):
        # Explicit controller lifetime seam, not opened/anchored journals or approval.
        from contextlib import ExitStack
        stack=ExitStack();stack.enter_context(patch.object(type(w),'_profile',return_value=None))
        stack.enter_context(patch.object(type(w),'journals',new_callable=PropertyMock,return_value=journals))
        stack.enter_context(patch.object(m.ProtectedNativeMailboxFactory,'_profile',return_value=None))
        return stack
    def test_exact_six_journal_identity_required(self):
        w,f,j=self.shell()
        for actual in (tuple(j.values())[:-1],list(j.values()),tuple(reversed(tuple(j.values())))):
            with self.mechanics(w,j),patch.object(type(f),'_journals',return_value=actual),patch.object(type(f),'serve_stream') as serve,self.assertRaises(m.CustodyDenied):w.serve_stream(factory=f,channel=None,remaining=lambda:60)
            serve.assert_not_called();self.assertFalse(w._request_used)
    def test_foreign_factory_thread_denied(self):
        w,f,j=self.shell();f._thread=-1
        with self.mechanics(w,j),patch.object(type(f),'_journals',return_value=tuple(j.values())),patch.object(type(f),'serve_stream') as serve,self.assertRaises(m.CustodyDenied):w.serve_stream(factory=f,channel=None,remaining=lambda:60)
        serve.assert_not_called()
    def test_owned_failure_cleans_factory_and_burns_request(self):
        w,f,j=self.shell()
        with self.mechanics(w,j),patch.object(type(f),'_journals',return_value=tuple(j.values())),patch.object(type(f),'serve_stream',side_effect=ValueError('provider detail')),patch.object(type(f),'close') as close:
            with self.assertRaisesRegex(m.CustodyDenied,'^NATIVE_MAILBOX_WORKER_DENIED_OR_UNCERTAIN$'):w.serve_stream(factory=f,channel=None,remaining=lambda:60)
        close.assert_called_once_with(f);self.assertTrue(w._request_used);self.assertIsNone(w._factory)
    def test_cleanup_failure_has_fixed_diagnostic(self):
        w,f,j=self.shell()
        with self.mechanics(w,j),patch.object(type(f),'_journals',return_value=tuple(j.values())),patch.object(type(f),'serve_stream',side_effect=ValueError('provider detail')),patch.object(type(f),'close',side_effect=ValueError('cleanup detail')):
            with self.assertRaisesRegex(m.CustodyDenied,'^NATIVE_MAILBOX_WORKER_CLEANUP_UNCERTAIN$'):w.serve_stream(factory=f,channel=None,remaining=lambda:60)
        self.assertIsNone(w._factory);self.assertTrue(w._request_used)
    def test_owner_check_denies_foreign_thread(self):
        w,_,_=self.shell();w._thread=-1
        with self.assertRaises(m.CustodyDenied):w._owner()
if __name__=='__main__':unittest.main()
