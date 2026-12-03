"""I_Mortal fixed public anonymous-pipe fixtures, no process or network launch.

The fixture owner closes only its four exact retained descriptors. This tests
pipe IO, not production process ownership, descendant cleanup or OS isolation.
"""
import os
import time
import unittest

from I_Mortal_diagnostic_pipe_pump import (
    collect_owned_diagnostic, DiagnosticPipeDenied,
)


class FixturePipeOwner:
    def __init__(self):
        self.readers = []
        self.writers = []
        self.descriptors = set()
        self.identities = {}
        self.status = 0
        self.cleanup_calls = 0
        try:
            for _ in range(2):
                read, write = os.pipe()
                self.readers.append(read)
                self.writers.append(write)
                self.descriptors.update((read, write))
                for fd in (read, write):
                    os.set_inheritable(fd, False)
                info = os.fstat(read)
                self.identities[read] = (info.st_dev, info.st_ino)
        except BaseException:
            self.close_all()
            raise

    def write(self, stream, data):
        # Fixed fixture data is <= 2 bytes, below anonymous-pipe capacity.
        if os.write(self.writers[stream], data) != len(data):
            raise AssertionError('PUBLIC_PIPE_SHORT_WRITE')

    def close_writer(self, stream):
        fd = self.writers[stream]
        os.close(fd)
        self.descriptors.remove(fd)

    def validate_pipes(self, descriptors):
        if descriptors != tuple(self.readers):
            return False
        for fd in descriptors:
            if fd not in self.descriptors:
                return False
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != self.identities[fd]:
                return False
        return True

    def poll(self):
        return self.status

    def close_all(self):
        failures = []
        for fd in tuple(self.descriptors):
            try:
                os.close(fd)
                self.descriptors.remove(fd)
            except OSError:
                failures.append(fd)
        return not failures and not self.descriptors

    def retire_and_reap(self, deadline):
        self.cleanup_calls += 1
        # No child exists in this fixture; do not infer process reaping.
        return self.close_all() and time.monotonic() < deadline


class RealPipeTests(unittest.TestCase):
    def setUp(self):
        self.owner = FixturePipeOwner()
        self.addCleanup(self.final_cleanup)

    def final_cleanup(self):
        self.assertTrue(self.owner.close_all())
        self.assertEqual(self.owner.descriptors, set())

    def run_pump(self, **options):
        return collect_owned_diagnostic(self.owner, *self.owner.readers,
                                        **options)

    def denied(self, **options):
        with self.assertRaisesRegex(DiagnosticPipeDenied,
                                    '^DIAGNOSTIC_PIPE_DENIED$'):
            self.run_pump(**options)
        self.assertEqual(self.owner.cleanup_calls, 1)
        self.assertEqual(self.owner.descriptors, set())

    def close_writers(self):
        for stream in (0, 1):
            self.owner.close_writer(stream)

    def test_exact_two_stream_bytes(self):
        self.owner.write(0, b'Q')
        self.owner.write(1, b'P')
        self.close_writers()
        self.assertEqual(self.run_pump(), (b'Q', b'P'))
        self.assertEqual(self.owner.descriptors, set())

    def test_shared_budget_overflow(self):
        self.owner.write(0, b'Q')
        self.owner.write(1, b'P')
        self.close_writers()
        self.denied(limit=1)

    def test_exact_budget(self):
        self.owner.write(0, b'QP')
        self.close_writers()
        self.assertEqual(self.run_pump(limit=2), (b'QP', b''))

    def test_open_writer_after_reported_exit(self):
        self.denied(timeout=0.03)

    def test_one_eof_one_open_writer(self):
        self.owner.close_writer(0)
        self.denied(timeout=0.03)

    def test_eof_without_reported_exit(self):
        self.close_writers()
        self.owner.status = None
        self.denied(timeout=0.03)

    def test_nonzero_exit(self):
        self.close_writers()
        self.owner.status = 1
        self.denied()

    def test_empty_success(self):
        self.close_writers()
        self.assertEqual(self.run_pump(), (b'', b''))


if __name__ == '__main__':
    unittest.main()
