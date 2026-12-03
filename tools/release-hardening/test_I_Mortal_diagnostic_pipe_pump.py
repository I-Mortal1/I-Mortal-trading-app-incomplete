"""I_Mortal public OS/time/owner doubles only; no real pipes or children."""
import ast
import math
from pathlib import Path
import stat
import types
import unittest
from unittest.mock import Mock, call, patch

import I_Mortal_diagnostic_pipe_pump as pump


class PumpTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.reads = {10: [b'Q', b''], 11: [b'P', b'']}
        self.calls = []
        self.cleanup_calls = 0
        self.valid = True
        self.cleanup = True
        self.status = 0
        self.mode = stat.S_IFIFO
        self.owner = types.SimpleNamespace(
            validate_pipes=lambda fds: self.valid,
            poll=lambda: self.status,
            retire_and_reap=self.retire,
        )
        self.os_double = types.SimpleNamespace(
            fstat=lambda fd: types.SimpleNamespace(st_mode=self.mode),
            set_blocking=lambda fd, flag: None,
            get_blocking=lambda fd: False,
            read=self.read,
        )
        self.time_double = types.SimpleNamespace(
            monotonic=lambda: self.now, sleep=self.sleep)
        self.patches = [patch.object(pump, 'os', self.os_double),
                        patch.object(pump, 'time', self.time_double)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def retire(self, deadline):
        self.cleanup_calls += 1
        return self.cleanup

    def read(self, fd, size):
        self.calls.append((fd, size))
        queue = self.reads[fd]
        if not queue:
            raise BlockingIOError()
        value = queue.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    def sleep(self, seconds):
        self.now += seconds

    def run_pump(self, **options):
        return pump.collect_owned_diagnostic(self.owner, 10, 11, **options)

    def denied(self, **options):
        with self.assertRaisesRegex(pump.DiagnosticPipeDenied,
                                    '^DIAGNOSTIC_PIPE_DENIED$'):
            self.run_pump(**options)
        self.assertEqual(self.cleanup_calls, 1)

    def test_success(self):
        self.assertEqual(self.run_pump(), (b'Q', b'P'))
        self.assertEqual(self.cleanup_calls, 1)
        self.assertTrue(all(size == 4096 for _, size in self.calls))

    def test_overflow(self):
        self.denied(limit=1)

    def test_exit_failure(self):
        self.status = 1
        self.denied()

    def test_boolean_exit(self):
        self.status = False
        self.denied()

    def test_owner_denial_before_reads(self):
        self.valid = False
        self.denied()
        self.assertEqual(self.calls, [])

    def test_wrong_descriptor_type(self):
        self.mode = stat.S_IFREG
        self.denied()
        self.assertEqual(self.calls, [])

    def test_cleanup_finishes_before_output_is_finalized(self):
        finish = pump.BoundedDiagnosticOutput.finish

        def checked_finish(collector):
            self.assertEqual(self.cleanup_calls, 1)
            return finish(collector)

        with patch.object(pump.BoundedDiagnosticOutput, 'finish', checked_finish):
            self.assertEqual(self.run_pump(), (b'Q', b'P'))

    def test_cleanup_uncertainty_suppresses_output(self):
        self.cleanup = False
        with patch.object(pump.BoundedDiagnosticOutput, 'finish') as finalize:
            self.denied()
            finalize.assert_not_called()

    def test_cleanup_clock_failure_returns_fixed_denial(self):
        with patch.object(self.time_double, 'monotonic', side_effect=OSError('SYNTHETIC_CLOCK_ERROR')):
            with patch.object(pump.BoundedDiagnosticOutput, 'finish') as finalize:
                with self.assertRaisesRegex(pump.DiagnosticPipeDenied, '^DIAGNOSTIC_PIPE_DENIED$'):
                    self.run_pump(timeout=0)
                finalize.assert_not_called()
        self.assertEqual(self.cleanup_calls, 0)

    def test_linux_owner_does_not_close_a_replaced_pipe(self):
        path = Path(__file__).resolve().parents[1] / 'I_Mortal_linux_pipe_owner.py'
        tree = ast.parse(path.read_bytes())
        owner_class = next(node for node in tree.body
                           if isinstance(node, ast.ClassDef) and node.name == 'LinuxPipeOwner')
        cleanup = next(node for node in owner_class.body
                       if isinstance(node, ast.FunctionDef) and node.name == 'retire_and_reap')
        thread = object()
        os_double = Mock()
        namespace = {
            'math': math,
            'os': os_double,
            'threading': types.SimpleNamespace(current_thread=lambda: thread),
            'time': self.time_double,
        }
        exec(compile(ast.Module(body=[cleanup], type_ignores=[]), str(path), 'exec'), namespace)

        for descriptor, identity in ((12, 'original'), (10, 'replacement')):
            with self.subTest(descriptor=descriptor, identity=identity):
                stream = Mock()
                stream.fileno.return_value = descriptor
                owner = types.SimpleNamespace(
                    _thread=thread, _cleaning=False, _retired=False, _close_uncertain=False,
                    _tree_empty=True, _reaped=True, _streams=(stream,), _closed_streams=set(),
                    _fds=(10,), _identities=(None, None, 'original'), _identity=lambda _: identity,
                )
                self.assertFalse(namespace['retire_and_reap'](owner, 1.0))
                self.assertTrue(owner._close_uncertain)
                self.assertFalse(owner._retired)
                stream.close.assert_not_called()
        os_double.close.assert_not_called()

        owner = types.SimpleNamespace(
            _thread=thread, _cleaning=False, _retired=False, _close_uncertain=False,
            _tree_empty=True, _reaped=True, _streams=(), _closed_streams=set(),
            _events=17, _kill=18, _pidfd=19, _directory=20,
            _control_identities=('events', 'kill'), _identities=('directory', 'pidfd'),
            _identity=lambda fd: {17: 'replacement', 18: 'kill', 19: 'pidfd', 20: 'directory'}[fd],
        )
        self.assertFalse(namespace['retire_and_reap'](owner, 1.0))
        self.assertTrue(owner._close_uncertain)
        self.assertFalse(owner._retired)
        self.assertEqual(owner._events, 17)
        os_double.close.assert_not_called()

        self.assertFalse(namespace['retire_and_reap'](owner, 1.0))
        os_double.close.assert_not_called()

        owner = types.SimpleNamespace(
            _thread=thread, _cleaning=False, _retired=False, _close_uncertain=False,
            _tree_empty=True, _reaped=True, _streams=(), _closed_streams=set(),
            _events=17, _kill=18, _pidfd=19, _directory=20,
            _control_identities=('events', 'kill'), _identities=('directory', 'pidfd'),
            _identity={17: 'events', 18: 'kill', 19: 'pidfd', 20: 'directory'}.__getitem__,
        )
        self.assertTrue(namespace['retire_and_reap'](owner, 1.0))
        self.assertTrue(owner._retired)
        self.assertTrue(namespace['retire_and_reap'](owner, 1.0))
        self.assertEqual(os_double.close.call_args_list, [call(17), call(18), call(19), call(20)])
        self.assertEqual((owner._events, owner._kill, owner._pidfd, owner._directory),
                         (None, None, None, None))

    def test_windows_owner_does_not_close_a_replaced_pipe(self):
        path = Path(__file__).resolve().parents[1] / 'I_Mortal_windows_pipe_owner.py'
        tree = ast.parse(path.read_bytes())
        owner_class = next(node for node in tree.body
                           if isinstance(node, ast.ClassDef) and node.name == 'WindowsPipeOwner')
        cleanup = next(node for node in owner_class.body
                       if isinstance(node, ast.FunctionDef) and node.name == 'retire_and_reap')
        thread = object()
        native = Mock()
        handles = Mock()
        namespace = {
            'math': math, 'native': native, 'msvcrt': handles, 'time': self.time_double,
            'threading': types.SimpleNamespace(current_thread=lambda: thread),
        }
        exec(compile(ast.Module(body=[cleanup], type_ignores=[]), str(path), 'exec'), namespace)
        for descriptor, handle in ((12, 100), (10, 101)):
            with self.subTest(descriptor=descriptor, handle=handle):
                stream = Mock()
                stream.fileno.return_value = descriptor
                handles.get_osfhandle.return_value = handle
                owner = types.SimpleNamespace(
                    _thread=thread, _cleaning=False, _retired=False, _close_uncertain=False,
                    _tree_empty=True, _process_exited=True, _streams=(stream,), _closed_streams=set(),
                    _fds=(10,), _handles=(100,),
                )
                self.assertFalse(namespace['retire_and_reap'](owner, 1.0))
                self.assertTrue(owner._close_uncertain)
                self.assertFalse(owner._retired)
                stream.close.assert_not_called()
        native.close.assert_not_called()

    def test_reader_fault(self):
        self.reads[10] = [OSError('PUBLIC_FAULT')]
        self.denied()

    def test_descendant_holds_pipe_after_exit(self):
        self.reads = {10: [], 11: []}
        self.denied(timeout=0.02)
        self.assertLess(self.now, 0.03)

    def test_eof_does_not_replace_process_exit(self):
        self.status = None
        self.denied(timeout=0.02)

    def test_invalid_timeout(self):
        self.denied(timeout=True)
        self.assertEqual(self.calls, [])

    def test_descriptor_drift(self):
        original = self.os_double.read
        def changed(fd, size):
            self.valid = False
            return original(fd, size)
        self.os_double.read = changed
        self.denied()

    def run_prebuild(self, deadline=180):
        return pump.collect_owned_prebuild_check(self.owner, 10, 11,
                                                 deadline=deadline)

    def prebuild_denied(self, deadline=180):
        with self.assertRaisesRegex(pump.DiagnosticPipeDenied,
                                    '^DIAGNOSTIC_PIPE_DENIED$'):
            self.run_prebuild(deadline)
        self.assertEqual(self.cleanup_calls, 1)

    def test_prebuild_exact_byte_budget(self):
        chunk = b'Q' * 4096
        self.reads = {10: [chunk] * 16 + [b''], 11: [b'']}
        self.assertEqual(self.run_prebuild(), chunk * 16)
        self.assertEqual(self.cleanup_calls, 1)

    def test_prebuild_stdout_overflow(self):
        self.reads = {10: [b'Q' * 4096] * 16 + [b'X', b''], 11: [b'']}
        self.prebuild_denied()

    def test_prebuild_stderr_denies_success(self):
        self.prebuild_denied()

    def test_prebuild_empty_stdout_denies_success(self):
        self.reads = {10: [b''], 11: [b'']}
        self.prebuild_denied()

    def test_prebuild_rejects_deadline_above_ceiling(self):
        self.prebuild_denied(180.01)
        self.assertEqual(self.calls, [])

    def test_prebuild_uses_earlier_watchdog_deadline(self):
        self.reads = {10: [], 11: []}
        self.prebuild_denied(0.02)
        self.assertAlmostEqual(self.now, 0.02)

    def test_prebuild_suppresses_worker_error_categories(self):
        self.status = 126
        self.prebuild_denied()

    def test_worker_still_reports_fixed_exit_category(self):
        self.reads[11] = [b'']
        self.status = 126
        with self.assertRaisesRegex(pump.DiagnosticPipeDenied,
                                    '^DIAGNOSTIC_PIPE_DENIED_SILENT_EXIT_126$'):
            pump.collect_owned_worker_phase(self.owner, 10, 11,
                                            phase='transform', deadline=1)
        self.assertEqual(self.cleanup_calls, 1)


if __name__ == '__main__':
    unittest.main()
