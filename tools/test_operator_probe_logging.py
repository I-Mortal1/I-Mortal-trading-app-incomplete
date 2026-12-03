"""I_Mortal mock-only logging tests; no SSH/cloud, credentials or builders."""
from pathlib import Path
import ast,contextlib,importlib.util,io,json,subprocess,tempfile,unittest
from unittest.mock import patch
s=importlib.util.spec_from_file_location('I_Mortal_status_probe',Path(__file__).with_name('inspect-python-build-target.py'))
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class RemoteAdmission(unittest.TestCase):
    def test_cloud_wrapper_and_identity_tool_deny_before_work(self):
        root = Path(__file__).resolve().parents[1]
        denial = 'I_Mortal_OPERATOR_ORIGIN_ADMISSION_REQUIRED'
        wrapper = (root / 'scripts/google-cloud.sh').read_text()
        commands = [line for line in wrapper.splitlines()
                    if line.strip() and not line.lstrip().startswith('#')]
        self.assertEqual(commands, ["printf '%s\\n' '" + denial + "' >&2", 'exit 78'])
        tree = ast.parse((root / 'tools/prepare-trust-identities.py').read_bytes())
        guard = tree.body[1]
        self.assertIsInstance(guard, ast.Raise)
        self.assertEqual(guard.exc.func.id, 'SystemExit')
        self.assertEqual(ast.literal_eval(guard.exc.args[0]), denial)


    def test_cloud_migration_denies_apply_before_staging_and_drops_stderr(self):
        root = Path(__file__).resolve().parents[1]
        path = root / 'deployment/registration-core/native-challenges/cloud-migration.py'
        source = path.read_text()
        tree = ast.parse(source)
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == 'main')
        denial = next(node for node in main.body if isinstance(node, ast.If))
        self.assertEqual(ast.unparse(denial.test), 'a.apply')
        self.assertIsInstance(denial.body[0], ast.Raise)
        self.assertEqual(ast.literal_eval(denial.body[0].exc.args[0]),
                         'I_Mortal_OPERATOR_ORIGIN_ADMISSION_REQUIRED')
        self.assertLess(denial.lineno, next(node.lineno for node in main.body
                        if isinstance(node, ast.FunctionDef) and node.name == 'gc'))
        self.assertIn('stderr=subprocess.DEVNULL', source)
        self.assertNotIn('r.stderr', source)

    def test_bootstrap_verifier_discards_extractor_output(self):
        root = Path(__file__).resolve().parents[1]
        for relative in ('tools/verify-analysis-bootstrap-image.py',
                         'tools/verify-analysis-bootstrap-image-v2.py'):
            with self.subTest(path=relative):
                path = root / relative
                tree = ast.parse(path.read_bytes())
                main = next(node for node in tree.body
                            if isinstance(node, ast.FunctionDef) and node.name == 'main')
                self.assertEqual(ast.literal_eval(main.body[0].exc.args[0]), 'I_Mortal_PREBUILD_SECURITY_DENIED')
                extractor, = (node for node in ast.walk(main)
                              if isinstance(node, ast.Call) and ast.unparse(node.func) == 'subprocess.run')
                channels = {entry.arg: ast.unparse(entry.value) for entry in extractor.keywords}
                for name in ('stdin', 'stdout', 'stderr'):
                    self.assertEqual(channels[name], 'subprocess.DEVNULL')
                status, = (node.value for node in ast.walk(main) if isinstance(node, ast.Assign)
                           and any(isinstance(target, ast.Name) and target.id == 'status' for target in node.targets))
                self.assertEqual(ast.unparse(status.test), 'result.returncode')
                self.assertEqual(ast.literal_eval(status.body), 'INDEPENDENT_READBACK_EXTRACTION_FAILED')
                self.assertEqual(ast.literal_eval(status.orelse), 'INDEPENDENT_READBACK_EXTRACTION_COMPLETED')
                writer, = (node for node in ast.walk(main) if isinstance(node, ast.Call)
                           and isinstance(node.func, ast.Attribute) and node.func.attr == 'write_text'
                           and 'extract.log' in ast.unparse(node.func.value))
                expression = writer.args[0]
                self.assertIsInstance(expression.op, ast.Add)
                self.assertEqual(ast.unparse(expression.left), 'status')
                self.assertEqual(ast.literal_eval(expression.right), chr(10))

    def test_analysis_verifiers_with_subprocess_calls_deny_at_entry(self):
        calls = {'subprocess.run', 'subprocess.Popen',
                 'subprocess.check_output', 'subprocess.check_call'}
        count = 0
        for path in sorted(Path(__file__).resolve().parent.glob('verify-analysis-*.py')):
            tree = ast.parse(path.read_bytes())
            if not any(isinstance(node, ast.Call) and ast.unparse(node.func) in calls
                       for node in ast.walk(tree)):
                continue
            count += 1
            with self.subTest(verifier=path.name):
                main = next(node for node in tree.body
                            if isinstance(node, ast.FunctionDef) and node.name == 'main')
                self.assertIsInstance(main.body[0], ast.Raise)
                self.assertEqual(ast.literal_eval(main.body[0].exc.args[0]),
                                 'I_Mortal_PREBUILD_SECURITY_DENIED')
        self.assertGreaterEqual(count, 31)

    def test_reviewed_analysis_verifiers_keep_early_denial_and_fixed_logs(self):
        root = Path(__file__).resolve().parent
        reviewed = []
        for path in sorted(root.glob('verify-analysis-*.py')):
            raw = path.read_bytes()
            if b'CHILD_EXIT_NONZERO' not in raw:
                continue
            reviewed.append(path.name)
            with self.subTest(verifier=path.name):
                tree = ast.parse(raw)
                main = next(node for node in tree.body
                            if isinstance(node, ast.FunctionDef) and node.name == 'main')
                self.assertIsInstance(main.body[0], ast.Raise)
                self.assertEqual(ast.literal_eval(main.body[0].exc.args[0]),
                                 'I_Mortal_PREBUILD_SECURITY_DENIED')
                for node in ast.walk(main):
                    if isinstance(node, ast.Call) and ast.unparse(node.func) == 'subprocess.run':
                        streams = {kw.arg: ast.unparse(kw.value) for kw in node.keywords}
                        self.assertNotIn('capture_output', streams)
                        self.assertEqual(streams.get('stderr'), 'subprocess.DEVNULL')
                self.assertNotIn(b'write_text(result.stdout+result.stderr)', raw)
        self.assertEqual(len(reviewed), 29)

    def test_provider_image_helper_failure_is_value_free(self):
        root = Path(__file__).resolve().parents[1]
        path = root / 'tools/build-provider-runtime-image.py'
        tree = ast.parse(path.read_bytes())
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == 'main')
        self.assertIsInstance(main.body[0], ast.Raise)
        self.assertEqual(ast.literal_eval(main.body[0].exc.args[0]), 'I_Mortal_PREBUILD_SECURITY_DENIED')
        helper = next(node for node in main.body
                      if isinstance(node, ast.FunctionDef) and node.name == 'run')
        namespace = {'subprocess': subprocess}
        exec(compile(ast.Module(body=[helper], type_ignores=[]), str(path), 'exec'), namespace)
        with patch.object(subprocess, 'run', side_effect=OSError('SYNTHETIC_PRIVATE_PATH')) as run:
            with self.assertRaisesRegex(RuntimeError, '^PROVIDER_IMAGE_HELPER_FAILED$') as failure:
                namespace['run'](['synthetic-command'])
        self.assertTrue(failure.exception.__suppress_context__)
        for channel in ('stdin', 'stdout', 'stderr'):
            self.assertIs(run.call_args.kwargs[channel], subprocess.DEVNULL)

    def test_target_audit_denies_and_keeps_child_stderr_out_of_logs(self):
        root = Path(__file__).resolve().parents[1]
        path = root / 'deployment/registration-core/audits/run-target-admission.py'
        tree = ast.parse(path.read_bytes())
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == 'main')
        denial = main.body[0]
        self.assertIsInstance(denial, ast.Raise)
        self.assertEqual(ast.literal_eval(denial.exc.args[0]), 'I_Mortal_PREBUILD_SECURITY_DENIED')
        calls = [node for node in ast.walk(main)
                 if isinstance(node, ast.Call) and ast.unparse(node.func) == 'subprocess.run']
        self.assertEqual(len(calls), 2)
        for call in calls:
            stderr = next(kw.value for kw in call.keywords if kw.arg == 'stderr')
            self.assertEqual(ast.unparse(stderr), 'subprocess.DEVNULL')
        writers = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Attribute) and node.func.attr == 'write_text'
                   and 'checks.log' in ast.unparse(node.func.value)]
        self.assertEqual(len(writers), 1)
        status = writers[0].args[0]
        self.assertIsInstance(status, ast.IfExp)
        self.assertEqual(ast.unparse(status.test), 'result.returncode')
        self.assertEqual(ast.literal_eval(status.body), 'TARGET_AUDIT_CHILD_FAILED\n')
        self.assertEqual(ast.literal_eval(status.orelse), 'TARGET_AUDIT_CHILD_COMPLETED\n')

    def test_apple_route_diagnostic_denies_compile_and_discards_child_stderr(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / 'tools/run-apple-signing-route-checks.py').read_text()
        tree = ast.parse(source)
        main = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == 'main')
        denial = next(node for node in main.body if isinstance(node, ast.If))
        self.assertEqual(ast.unparse(denial.test), 'not args.preflight')
        self.assertIsInstance(denial.body[0], ast.Raise)
        self.assertEqual(ast.literal_eval(denial.body[0].exc.args[0]),
                         'I_Mortal_PREBUILD_SECURITY_DENIED')
        self.assertIn('stderr=subprocess.DEVNULL', source)
        self.assertNotIn('print(r.stdout', source)
        self.assertNotIn('r.stderr', source)

    def test_apple_route_preflight_and_swift_runner_use_current_vector_count(self):
        root = Path(__file__).resolve().parents[1]
        vectors = root / 'components/apple/Tests/IMortalBiometricLoginTests/Fixtures/signing-route-vectors.json'
        matrix = json.loads(vectors.read_bytes())
        self.assertEqual(matrix['scope'], 'shape-and-routing-not-authority')
        count = len(matrix['cases'])
        self.assertEqual(count, 73)
        python_runner = (root / 'tools/run-apple-signing-route-checks.py').read_text()
        swift_runner = (root / 'tools/native-signing-route-checks.swift').read_text()
        self.assertIn(f"len(matrix['cases'])!={count}", python_runner)
        self.assertIn(f'cases.count == {count}', swift_runner)
        self.assertIn(f'macos_vectors_passed={count}', python_runner)
        for source in (python_runner, swift_runner):
            self.assertIn(f'APPLE_NATIVE_SIGNING_ROUTE_VECTORS_{count}_PASSED', source)

    def test_denial_precedes_subprocess_launch_and_output_creation(self):
        with patch.object(m.subprocess, 'run') as run, patch.object(Path, 'mkdir') as mkdir:
            for entry in (m.status_probe, m.main):
                with self.subTest(entry=entry.__name__), self.assertRaisesRegex(
                    SystemExit, '^I_Mortal_REMOTE_PROBE_ADMISSION_REQUIRED$'
                ):
                    entry()
            run.assert_not_called()
            mkdir.assert_not_called()


class Probe(unittest.TestCase):
    def setUp(self):
        # Exercise post-admission logging with no real subprocess in these fixtures.
        self.enterContext(patch.object(m, 'require_remote_probe_admission'))

    def test_transport_output_is_discarded_not_captured(self):
        class Result:
            returncode=0
            @property
            def stdout(self):raise AssertionError('must not read raw stdout')
            @property
            def stderr(self):raise AssertionError('must not read raw stderr')
        with patch.object(m.subprocess,'run',return_value=Result()) as run:r=m.status_probe()
        self.assertEqual(r['outcome'],'completed');self.assertFalse(r['inventory_accepted'])
        self.assertIs(run.call_args.kwargs['stdout'],subprocess.DEVNULL);self.assertIs(run.call_args.kwargs['stderr'],subprocess.DEVNULL)
        self.assertNotIn('capture_output',run.call_args.kwargs)
    def test_failed_output_values_do_not_reach_result(self):
        with patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],2,'SYNTHETIC_STDOUT','SYNTHETIC_STDERR')):
            encoded=json.dumps(m.status_probe())
        self.assertNotIn('SYNTHETIC',encoded);self.assertIn('failed',encoded)
    def test_timeout_payload_is_not_returned(self):
        with patch.object(m.subprocess,'run',side_effect=subprocess.TimeoutExpired('fixed',55,output='SYNTHETIC_TIMEOUT',stderr='SYNTHETIC_ERROR')):
            r=m.status_probe()
        self.assertEqual(r['outcome'],'timeout');self.assertNotIn('SYNTHETIC',json.dumps(r))
    def test_os_error_text_is_not_returned(self):
        with patch.object(m.subprocess,'run',side_effect=OSError('SYNTHETIC_OS_ERROR')):r=m.status_probe()
        self.assertEqual(r['outcome'],'unavailable');self.assertNotIn('SYNTHETIC',json.dumps(r))
    def test_main_persists_only_fixed_status_and_preserves_history(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'artifacts').mkdir();old=root/'artifacts/historical';old.mkdir();(old/'evidence.txt').write_text('public evidence')
            target=root/'artifacts/fresh';screen=io.StringIO()
            with patch.object(m,'ROOT',root),patch.object(m,'OUTPUT',target),patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'SYNTHETIC_STDOUT','SYNTHETIC_STDERR')),contextlib.redirect_stdout(screen):
                self.assertEqual(m.main(),0)
            self.assertEqual([p.name for p in target.iterdir()],['status.json'])
            self.assertNotIn('SYNTHETIC',(target/'status.json').read_text()+screen.getvalue())
            self.assertEqual((old/'evidence.txt').read_text(),'public evidence')
    def test_existing_destination_denies_before_remote_probe(self):
        with tempfile.TemporaryDirectory() as d,patch.object(m,'OUTPUT',Path(d)),patch.object(m.subprocess,'run') as run:
            with self.assertRaises(SystemExit):m.main()
            run.assert_not_called()
if __name__=='__main__':unittest.main()
