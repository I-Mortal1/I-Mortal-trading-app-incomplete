"""I_Mortal Linux owner doubles only; no cgroup, pidfd, child or signal IO."""
from contextlib import ExitStack
import fcntl
import importlib.util
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    'I_Mortal_public_verifier_owner', Path(__file__).with_name('I_Mortal_linux_verifier_owner.py'))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class VerifierOwnerTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.info = {fd: SimpleNamespace(st_dev=1, st_ino=fd,
                     st_mode=stat.S_IFDIR if fd == 10 else stat.S_IFIFO if fd in (12, 13, 14) else stat.S_IFREG)
                     for fd in range(10, 17)}
        self.stack.enter_context(patch.object(native.os, 'fstat', side_effect=lambda fd: self.info[fd]))
        self.stack.enter_context(patch.object(native.fcntl, 'fcntl', side_effect=
            lambda fd, command: fcntl.FD_CLOEXEC if command == fcntl.F_GETFD else os.O_RDONLY))
        self.wait = self.stack.enter_context(patch.object(native.os, 'waitid', return_value=None))
        self.write = self.stack.enter_context(patch.object(native.os, 'write', return_value=1))
        self.close = self.stack.enter_context(patch.object(native.os, 'close'))
        self.clock = self.stack.enter_context(patch.object(native.time, 'monotonic', return_value=1.0))
        self.stack.enter_context(patch.object(native.time, 'sleep'))
        self.streams = tuple(SimpleNamespace(fileno=Mock(return_value=fd), close=Mock())
                             for fd in (12, 13, 14))

    def owner(self, streams=None):
        return native.LinuxVerifierPipeOwner(10, 11, *(self.streams if streams is None else streams),
                                             events_fd=15, kill_fd=16)

    def test_three_stream_constructor_and_poll(self):
        owner = self.owner()
        self.assertTrue(owner.validate_pipes((12, 13, 14)))
        self.assertIsNone(owner.poll())
        self.write.assert_not_called()

    def test_duplicate_descriptor_denied(self):
        duplicate = (self.streams[0], self.streams[0], self.streams[2])
        with self.assertRaises(ValueError):
            self.owner(duplicate)
        self.wait.assert_not_called()

    def test_pipe_alias_with_different_numbers_denied(self):
        self.info[13].st_ino = 12
        with self.assertRaises(ValueError):
            self.owner()
        self.write.assert_not_called()

    def test_pipe_alias_after_transfer_is_sticky(self):
        owner = self.owner()
        self.info[14].st_ino = 12
        self.assertFalse(owner.validate_pipes((12, 13, 14)))
        self.info[14].st_ino = 14
        self.assertFalse(owner.validate_pipes((12, 13, 14)))

    def test_control_drift_is_sticky(self):
        owner = self.owner()
        self.info[15].st_ino = 999
        self.assertFalse(owner.validate_pipes((12, 13, 14)))
        self.info[15].st_ino = 15
        self.assertFalse(owner.validate_pipes((12, 13, 14)))
        with self.assertRaises(ValueError):
            owner.poll()

    def test_expired_deadline_still_requests_retirement(self):
        owner = self.owner()
        self.assertFalse(owner.retire_and_reap(0.5))
        self.write.assert_called_once_with(16, b'1')
        self.close.assert_not_called()

    def test_zero_deadline_cleanup_and_no_duplicate_close(self):
        owner = self.owner()
        with patch.object(owner, '_empty', return_value=True):
            self.wait.return_value = SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
            self.assertTrue(owner.retire_and_reap(0.0))
        self.write.assert_called_once_with(16, b'1')
        self.assertEqual(self.close.call_count, 4)
        for stream in self.streams:
            stream.close.assert_called_once()
        self.assertTrue(owner.retire_and_reap(2.0))
        self.assertEqual(self.close.call_count, 4)

    def test_nonfinite_clock_after_retirement_request(self):
        owner = self.owner()
        self.clock.return_value = float('nan')
        self.assertFalse(owner.retire_and_reap(0.0))
        self.write.assert_called_once_with(16, b'1')
        self.close.assert_not_called()

    def test_control_substitution_blocks_retirement_write(self):
        owner = self.owner()
        self.info[16].st_ino = 999
        self.assertFalse(owner.retire_and_reap(2.0))
        self.write.assert_not_called()

    def test_close_uncertainty_never_retries_fd(self):
        owner = self.owner()
        self.close.side_effect = OSError('public fixture close uncertainty')
        with patch.object(owner, '_empty', return_value=True):
            self.wait.return_value = SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
            self.assertFalse(owner.retire_and_reap(2.0))
            self.assertFalse(owner.retire_and_reap(2.0))
        self.close.assert_called_once_with(15)


if __name__ == '__main__':
    unittest.main()
