"""I_Mortal six owned descriptors, public bytes only; no child or verifier."""
import os
import time
import unittest

from repository_verifier_pump import collect_verifier_pipes, VerifierPipeDenied


class PublicPipeOwner:
    """Fixture ownership only; poll is synthetic and no process is reaped."""

    def __init__(self):
        self.readers = []
        self.writers = []
        self.owned = set()
        self.identities = {}
        self.status = 0
        self.cleanup_calls = 0
        try:
            for _ in range(3):
                read, write = os.pipe()
                self.owned.update((read, write))
                self.readers.append(read)
                self.writers.append(write)
                for fd in (read, write):
                    os.set_inheritable(fd, False)
                info = os.fstat(read)
                self.identities[read] = (info.st_dev, info.st_ino, info.st_mode)
        except BaseException:
            self.close_all()
            raise

    def write(self, channel, value):
        if type(value) is not bytes or not 1 <= len(value) <= 2:
            raise AssertionError('PUBLIC_FIXTURE_BYTES_ONLY')
        if os.write(self.writers[channel], value) != len(value):
            raise AssertionError('PUBLIC_FIXTURE_SHORT_WRITE')

    def close_writer(self, channel):
        fd = self.writers[channel]
        os.close(fd)
        self.owned.remove(fd)

    def validate_pipes(self, fds):
        if fds != tuple(self.readers):
            return False
        for fd in fds:
            if fd not in self.owned or os.get_inheritable(fd):
                return False
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino, info.st_mode) != self.identities[fd]:
                return False
        return True

    def poll(self):
        return self.status

    def close_all(self):
        failed = False
        for fd in tuple(self.owned):
            try:
                os.close(fd)
                self.owned.remove(fd)
            except OSError:
                failed = True
        return not failed and not self.owned

    def retire_and_reap(self, deadline):
        self.cleanup_calls += 1
        return self.close_all() and time.monotonic() < deadline


class RealVerifierPipeTests(unittest.TestCase):
    def setUp(self):
        self.owner = PublicPipeOwner()
        self.addCleanup(self.cleanup)

    def cleanup(self):
        self.assertTrue(self.owner.close_all())
        self.assertFalse(self.owner.owned)

    def collect(self, **changes):
        options = dict(timeout=0.1, payload_limit=2, status_limit=2,
                       error_limit=2, aggregate_limit=6)
        options.update(changes)
        return collect_verifier_pipes(self.owner, tuple(self.owner.readers), **options)

    def close_writers(self):
        for channel in range(3):
            self.owner.close_writer(channel)

    def deny(self, **changes):
        with self.assertRaisesRegex(VerifierPipeDenied, '^REPOSITORY_VERIFIER_PIPE_DENIED$'):
            self.collect(**changes)
        self.assertEqual(self.owner.cleanup_calls, 1)
        self.assertFalse(self.owner.owned)

    def test_exact_three_streams(self):
        for channel, value in enumerate((b'Q', b'P', b'E')):
            self.owner.write(channel, value)
        self.close_writers()
        self.assertEqual(self.collect(), (b'Q', b'P', b'E'))
        self.assertEqual(self.owner.cleanup_calls, 1)
        self.assertFalse(self.owner.owned)

    def test_exact_aggregate_cap_empty_errors(self):
        self.owner.write(0, b'QQ')
        self.owner.write(1, b'PP')
        self.close_writers()
        self.assertEqual(self.collect(aggregate_limit=4), (b'QQ', b'PP', b''))

    def test_aggregate_overflow(self):
        self.owner.write(0, b'QQ')
        self.owner.write(1, b'PP')
        self.close_writers()
        self.deny(aggregate_limit=3)

    def test_channel_overflow(self):
        self.owner.write(0, b'QQ')
        self.owner.write(1, b'P')
        self.close_writers()
        self.deny(payload_limit=1, aggregate_limit=5)

    def test_retained_writer_after_reported_exit(self):
        self.owner.write(0, b'Q')
        self.owner.write(1, b'P')
        self.owner.close_writer(0)
        self.owner.close_writer(1)
        self.deny(timeout=0.03)

    def test_eof_without_exit(self):
        self.owner.write(0, b'Q')
        self.owner.write(1, b'P')
        self.close_writers()
        self.owner.status = None
        self.deny(timeout=0.03)

    def test_failed_exit(self):
        self.close_writers()
        self.owner.status = 1
        self.deny()

    def test_empty_required_streams(self):
        self.close_writers()
        self.deny()


if __name__ == '__main__':
    unittest.main()
