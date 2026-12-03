"""I_Mortal collector-prefix tests; no SDK, network, TPM, HSM or build actions."""
from pathlib import Path
import ast,subprocess,unittest
from unittest.mock import MagicMock, patch
ROOT=Path(__file__).resolve().parents[1]
HSM=ROOT/'tools/refresh-hsm-public-evidence.py'
class Collectors(unittest.TestCase):
    def runner(self):
        tree=ast.parse(HSM.read_text());fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
        namespace={'subprocess':subprocess,'cli':['fixed-public-cli'],'RuntimeError':RuntimeError}
        exec(compile(ast.Module(body=[fn],type_ignores=[]),str(HSM),'exec'),namespace)
        return namespace['run']
    def test_hsm_diagnostics_are_discarded_without_access(self):
        class Result:
            returncode=0;stdout=b'public evidence'
            @property
            def stderr(self):raise AssertionError('must not retrieve diagnostics')
        with patch.object(subprocess,'run',return_value=Result()) as invoked:
            self.assertEqual(self.runner()(['describe'],'public-role'),b'public evidence')
        self.assertIs(invoked.call_args.kwargs['stderr'],subprocess.DEVNULL)
        self.assertIs(invoked.call_args.kwargs['stdin'],subprocess.DEVNULL)
        self.assertNotIn('capture_output',invoked.call_args.kwargs)
    def test_failed_hsm_command_does_not_surface_raw_error_values(self):
        with patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],2,b'SYNTHETIC_STDOUT',b'SYNTHETIC_STDERR')):
            with self.assertRaises(RuntimeError) as context:self.runner()(['describe'],'public-role')
        self.assertNotIn('SYNTHETIC',str(context.exception))
    def test_collector_exception_reports_only_a_fixed_failure(self):
        tree=ast.parse(HSM.read_text());handlers=[h for n in tree.body if isinstance(n,ast.Try) for h in n.handlers]
        self.assertEqual(len(handlers),1)
        self.assertEqual(ast.unparse(handlers[0].body[0]),"report['failure'] = 'PUBLIC_HSM_EVIDENCE_REVIEW_FAILED'")
    def test_hidden_tpm_builder_denies_before_imports_or_remote_actions(self):
        path=ROOT/'tools/collect-tpm-parameter-review.py';tree=ast.parse(path.read_text());guard=tree.body[1]
        self.assertIsInstance(guard,ast.Raise)
        with self.assertRaisesRegex(SystemExit,'^I_Mortal_PREBUILD_SECURITY_DENIED$'):
            exec(compile(ast.Module(body=[guard],type_ignores=[]),str(path),'exec'),{})
    def test_tpm_collector_persists_fixed_failure_status(self):
        path = ROOT / 'tools/collect-tpm-parameter-review.py'
        tree = ast.parse(path.read_bytes())
        runner = next(node for node in tree.body
                      if isinstance(node, ast.FunctionDef) and node.name == 'run')
        output = MagicMock()
        namespace = {'subprocess': subprocess, 'output': output}
        exec(compile(ast.Module(body=[runner], type_ignores=[]), str(path), 'exec'), namespace)
        result = subprocess.CompletedProcess([], 2, b'SYNTHETIC_STDOUT', b'SYNTHETIC_STDERR')
        with patch.object(subprocess, 'run', return_value=result) as invoked:
            with self.assertRaisesRegex(RuntimeError, '^PUBLIC_TPM_REVIEW_STEP_FAILED$'):
                namespace['run'](['fixed-public-tool'], 'public-status.log')
        self.assertIs(invoked.call_args.kwargs['stdin'], subprocess.DEVNULL)
        self.assertIs(invoked.call_args.kwargs['stderr'], subprocess.DEVNULL)
        destination = output.__truediv__.return_value
        destination.write_text.assert_called_once_with(
            'PUBLIC_TPM_REVIEW_STEP_FAILED', encoding='utf-8')

if __name__=='__main__':unittest.main()
