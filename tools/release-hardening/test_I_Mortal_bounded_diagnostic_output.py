"""I_Mortal public in-memory collector fixtures; no subprocess execution."""
import unittest

from I_Mortal_bounded_diagnostic_output import (
    BoundedDiagnosticOutput, DiagnosticOutputDenied, READ_CHUNK_BYTES,
)


class CollectorTests(unittest.TestCase):
    def denied(self, callback):
        with self.assertRaisesRegex(DiagnosticOutputDenied,
                                    '^DIAGNOSTIC_OUTPUT_DENIED$'):
            callback()

    def finish(self, collector):
        collector.eof(0)
        collector.eof(1)
        return collector.finish()

    def test_two_streams(self):
        c = BoundedDiagnosticOutput()
        c.feed(0, b'public stdout')
        c.feed(1, b'public stderr')
        self.assertEqual(self.finish(c), (b'public stdout', b'public stderr'))

    def test_shared_budget(self):
        c = BoundedDiagnosticOutput(3)
        c.feed(0, b'ab')
        self.denied(lambda: c.feed(1, b'cd'))

    def test_exact_budget(self):
        c = BoundedDiagnosticOutput(3)
        c.feed(0, b'ab')
        c.feed(1, b'c')
        self.assertEqual(self.finish(c), (b'ab', b'c'))

    def test_overflow_clears_retention(self):
        c = BoundedDiagnosticOutput(1)
        c.feed(0, b'Q')
        self.denied(lambda: c.feed(0, b'P'))
        self.assertEqual(c._total, 0)
        self.assertEqual(c._buffers, [bytearray(), bytearray()])

    def test_chunk_limit(self):
        c = BoundedDiagnosticOutput()
        self.denied(lambda: c.feed(0, b'Q' * (READ_CHUNK_BYTES + 1)))

    def test_empty_chunk_is_not_eof(self):
        self.denied(lambda: BoundedDiagnosticOutput().feed(0, b''))

    def test_subclass_hooks_not_called(self):
        class Hostile(bytes):
            def __len__(self):
                raise AssertionError('UNEXPECTED_HOOK')
        self.denied(lambda: BoundedDiagnosticOutput().feed(0, Hostile(b'Q')))

    def test_invalid_streams(self):
        for stream in (True, False, -1, 2, '0', None):
            with self.subTest(stream=stream):
                self.denied(lambda: BoundedDiagnosticOutput().feed(stream, b'Q'))

    def test_invalid_limits(self):
        for limit in (True, False, 0, -1, 131073, '3', None, 1.5):
            with self.subTest(limit=limit):
                self.denied(lambda: BoundedDiagnosticOutput(limit))

    def test_feed_after_eof(self):
        c = BoundedDiagnosticOutput()
        c.eof(0)
        self.denied(lambda: c.feed(0, b'Q'))

    def test_duplicate_eof(self):
        c = BoundedDiagnosticOutput()
        c.eof(1)
        self.denied(lambda: c.eof(1))

    def test_premature_finish_retires(self):
        c = BoundedDiagnosticOutput()
        c.eof(0)
        self.denied(c.finish)
        self.denied(lambda: c.eof(1))

    def test_finish_one_use(self):
        c = BoundedDiagnosticOutput()
        self.assertEqual(self.finish(c), (b'', b''))
        self.denied(c.finish)

    def test_all_operations_after_overflow_denied(self):
        c = BoundedDiagnosticOutput(1)
        self.denied(lambda: c.feed(0, b'QP'))
        self.denied(lambda: c.feed(1, b'Q'))
        self.denied(lambda: c.eof(0))
        self.denied(c.finish)

    def test_binary_preserved(self):
        c = BoundedDiagnosticOutput()
        c.feed(0, b'\x00\xff\xfe')
        self.assertEqual(self.finish(c), (b'\x00\xff\xfe', b''))

    def test_bounded_many_chunks(self):
        c = BoundedDiagnosticOutput(8192)
        for _ in range(8192):
            c.feed(0, b'Q')
        self.assertEqual(len(self.finish(c)[0]), 8192)


if __name__ == '__main__':
    unittest.main()
