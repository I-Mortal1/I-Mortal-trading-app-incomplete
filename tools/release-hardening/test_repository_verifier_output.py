"""I_Mortal public three-channel fixtures; no children or descriptor operations."""
import unittest

from repository_verifier_output import VerifierOutputCollector, VerifierOutputDenied


class VerifierOutputTests(unittest.TestCase):
    def collector(self, **changes):
        return VerifierOutputCollector(**dict(
            {'payload_limit': 8, 'status_limit': 8, 'error_limit': 8, 'aggregate_limit': 16},
            **changes))

    def assert_retired(self, collector):
        for action in (lambda: collector.feed(0, b'p'), lambda: collector.eof(0), collector.finish):
            with self.assertRaisesRegex(VerifierOutputDenied, '^REPOSITORY_VERIFIER_OUTPUT_DENIED$'):
                action()

    def test_three_separate_snapshots(self):
        c = self.collector()
        for channel, value in enumerate((b'payload', b'status', b'err')):
            c.feed(channel, value)
            c.eof(channel)
        self.assertEqual(c.finish(), (b'payload', b'status', b'err'))
        self.assert_retired(c)

    def test_each_channel_overflow(self):
        for channel in range(3):
            c = self.collector()
            with self.assertRaises(VerifierOutputDenied):
                c.feed(channel, b'x' * 9)
            self.assert_retired(c)

    def test_aggregate_overflow(self):
        c = self.collector(aggregate_limit=3)
        c.feed(0, b'pp')
        with self.assertRaises(VerifierOutputDenied):
            c.feed(1, b'ss')
        self.assert_retired(c)

    def test_incomplete_and_missing_required_streams(self):
        for missing in (0, 1, 2):
            c = self.collector()
            for channel in range(3):
                if channel != missing:
                    c.feed(channel, b'x')
                    c.eof(channel)
            with self.assertRaises(VerifierOutputDenied):
                c.finish()
            self.assert_retired(c)
        for empty in (0, 1):
            c = self.collector()
            for channel in range(3):
                if channel != empty:
                    c.feed(channel, b'x')
                c.eof(channel)
            with self.assertRaises(VerifierOutputDenied):
                c.finish()

    def test_late_data_and_duplicate_eof(self):
        for late in (False, True):
            c = self.collector()
            c.eof(2)
            with self.assertRaises(VerifierOutputDenied):
                c.feed(2, b'x') if late else c.eof(2)
            self.assert_retired(c)

    def test_abort_discards_and_retires(self):
        c = self.collector()
        c.feed(0, b'public')
        c.abort()
        c.abort()
        self.assert_retired(c)

    def test_active_and_invalid_inputs(self):
        class Active(bytes):
            def __len__(self):
                raise AssertionError('hook called')
        for channel, chunk in ((True, b'x'), (3, b'x'), (-1, b'x'),
                               (0, Active(b'x')), (0, bytearray(b'x')),
                               (0, b''), (0, b'x' * 4097)):
            c = self.collector()
            with self.assertRaises(VerifierOutputDenied):
                c.feed(channel, chunk)
            self.assert_retired(c)

    def test_constructor_limits(self):
        for changes in ({'payload_limit': True}, {'status_limit': 32769},
                        {'error_limit': 0}, {'aggregate_limit': 25},
                        {'aggregate_limit': False}, {'payload_limit': 524289}):
            with self.assertRaises(VerifierOutputDenied):
                self.collector(**changes)


if __name__ == '__main__':
    unittest.main()
