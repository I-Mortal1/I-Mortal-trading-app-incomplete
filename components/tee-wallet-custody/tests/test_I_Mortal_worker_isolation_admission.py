"""I_Mortal configured worker denial SOURCE/isolated-body fixtures; no subprocess."""
import ast,re,threading,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
class WorkerIsolationAdmissionTests(unittest.TestCase):
    def tree(self):return ast.parse((ROOT/'components/linux-device-host/host.py').read_text(encoding='utf-8'))
    def test_linux_gate_is_fixed_denial(self):
        node=next(n for n in self.tree().body if isinstance(n,ast.FunctionDef) and n.name=='require_accepted_worker_isolation')
        self.assertEqual(len(node.body),1);self.assertEqual(ast.unparse(node.body[0]),"raise ValueError('NATIVE_HOST_INTEGRATION_REQUIRED')")
    def test_linux_public_and_private_requests_deny_before_any_port(self):
        tree=self.tree();gate=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='require_accepted_worker_isolation');worker=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Worker')
        for name in ['request','_request']:
            function=next(n for n in worker.body if isinstance(n,ast.FunctionDef) and n.name==name)
            self.assertIsInstance(function.body[0],ast.If);self.assertEqual(ast.unparse(function.body[0]),'if self.executable:\n    require_accepted_worker_isolation()')
            namespace={};exec(compile(ast.Module(body=[gate,function],type_ignores=[]),'<public-worker-denial>','exec'),namespace)
            with self.assertRaisesRegex(ValueError,'^NATIVE_HOST_INTEGRATION_REQUIRED$'):namespace[name](SimpleNamespace(executable='/public/worker-fixture'),None,None)
    def test_unconfigured_linux_worker_preserves_unavailable_reply(self):
        tree=self.tree();worker=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Worker');function=next(n for n in worker.body if isinstance(n,ast.FunctionDef) and n.name=='_request')
        namespace={};exec(compile(ast.Module(body=[function],type_ignores=[]),'<public-unconfigured-worker>','exec'),namespace)
        value=namespace['_request'](SimpleNamespace(executable=None,stopped=False,lifecycle=threading.Lock()),{'id':'public-fixture'},'https://example.invalid')
        self.assertEqual(value,{'channel':'imortal.trading.v1','id':'public-fixture','ok':False,'error':'NATIVE_HOST_INTEGRATION_REQUIRED'})
    def test_windows_gate_precedes_lock_process_and_environment(self):
        source=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text(encoding='utf-8')
        self.assertRegex(source,r'void RequireAcceptedWorkerIsolation\(\)\s*\{\s*throw new InvalidOperationException\("NATIVE_HOST_INTEGRATION_REQUIRED"\);\s*\}')
        request=source.split('public async Task<string?> Request(',1)[1].split('private async Task<string?> RequestOwned',1)[0]
        self.assertLess(request.index('RequireAcceptedWorkerIsolation();'),request.index('requests.WaitAsync'))
        owned=source.split('private async Task<string?> RequestOwned',1)[1]
        self.assertLess(owned.index('RequireAcceptedWorkerIsolation();'),owned.index('ParseRequest(message)'));self.assertLess(owned.index('RequireAcceptedWorkerIsolation();'),owned.index('Process.Start(start)'))
    def test_ui_and_cleanup_entry_points_not_globally_gated(self):
        source=(ROOT/'components/linux-device-host/host.py').read_text(encoding='utf-8');main=next(n for n in self.tree().body if isinstance(n,ast.FunctionDef) and n.name=='main')
        self.assertNotIn('require_accepted_worker_isolation',ast.unparse(main));self.assertIn('def close(',source)
        windows=(ROOT/'components/windows-device-host/NativeWorker.cs').read_text(encoding='utf-8');self.assertIn('public void Dispose()',windows)
if __name__=='__main__':unittest.main(verbosity=2)
