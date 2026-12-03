"""I_Mortal public OS/owner doubles only; no real descriptors or children."""
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import repository_verifier_pump as pump


class VerifierPumpTests(unittest.TestCase):
    def run_case(self, *, status=0, cleanup=True, reads=None, clock=None,
                 validate=True, fds=(70, 71, 72), mode=stat.S_IFIFO, **limits):
        self.owner = SimpleNamespace(validate_pipes=Mock(return_value=validate),
                                     poll=Mock(return_value=status),
                                     retire_and_reap=Mock(return_value=cleanup))
        content = {70: [b'p', b''], 71: [b's', b''], 72: [b'']}
        if reads is not None:
            content.update(reads)
        def read(fd, count):
            self.assertEqual(count, 4096)
            value = content[fd].pop(0)
            if isinstance(value, Exception):
                raise value
            return value
        options = dict(timeout=1, payload_limit=8, status_limit=8,
                       error_limit=8, aggregate_limit=24)
        options.update(limits)
        with patch.object(pump.os, 'fstat', return_value=SimpleNamespace(st_mode=mode)), \
             patch.object(pump.os, 'set_blocking'), \
             patch.object(pump.os, 'get_blocking', return_value=False), \
             patch.object(pump.os, 'read', side_effect=read), \
             patch.object(pump.time, 'monotonic', side_effect=clock, return_value=1.0), \
             patch.object(pump.time, 'sleep'):
            return pump.collect_verifier_pipes(self.owner, fds, **options)

    def test_success_after_cleanup(self):
        self.assertEqual(self.run_case(), (b'p', b's', b''))
        self.owner.retire_and_reap.assert_called_once()

    def test_failed_or_boolean_exit(self):
        for status in (1, -1, False, True):
            with self.subTest(status=status):
                with self.assertRaises(pump.VerifierPipeDenied):
                    self.run_case(status=status)
                self.owner.retire_and_reap.assert_called_once()

    def test_cleanup_uncertainty(self):
        with self.assertRaises(pump.VerifierPipeDenied):
            self.run_case(cleanup=False)

    def test_each_stream_overflow(self):
        for fd in (70, 71, 72):
            with self.assertRaises(pump.VerifierPipeDenied):
                self.run_case(reads={fd: [b'x' * 9]})

    def test_invalid_descriptor_or_owner(self):
        for kwargs in ({'fds': (70, 70, 72)}, {'fds': (True, 71, 72)},
                       {'fds': [70, 71, 72]}, {'validate': False}, {'mode': stat.S_IFREG}):
            with self.assertRaises(pump.VerifierPipeDenied):
                self.run_case(**kwargs)

    def test_deadline_and_clock_regression(self):
        for values in ([1.0, 2.0, 2.0, 2.0], [1.0, 0.5, 1.0, 1.0],
                       [float('nan'), 1.0, 1.0]):
            with self.assertRaises(pump.VerifierPipeDenied):
                self.run_case(clock=values)
            self.owner.retire_and_reap.assert_called_once()

    def test_unavailable_clock_still_attempts_cleanup(self):
        with self.assertRaises(pump.VerifierPipeDenied):
            self.run_case(clock=OSError('public fixture clock failure'))
        self.owner.retire_and_reap.assert_called_once_with(0.0)

    def test_nonfinite_clock_still_attempts_cleanup(self):
        with self.assertRaises(pump.VerifierPipeDenied):
            self.run_case(clock=[float('nan'), float('inf'), float('nan')])
        self.owner.retire_and_reap.assert_called_once_with(0.0)

    def test_required_payload_or_status_missing(self):
        for fd in (70, 71):
            with self.assertRaises(pump.VerifierPipeDenied):
                self.run_case(reads={fd: [b'']})

    def test_retryable_read_is_bounded(self):
        self.assertEqual(self.run_case(reads={70: [BlockingIOError(), b'p', b'']}),
                         (b'p', b's', b''))


if __name__ == '__main__':
    unittest.main()
