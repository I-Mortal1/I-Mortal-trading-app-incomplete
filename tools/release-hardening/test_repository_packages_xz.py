"""I_Mortal native XZ public-fixture checks, no files or repository operations."""
from dataclasses import FrozenInstanceError
import hashlib
import lzma
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from repository_packages import decompress_public_index_xz as decode
from test_repository_packages import record


class XzTests(unittest.TestCase):
    def compressed(self, raw=b'public QP', **changes):
        return lzma.compress(raw, format=lzma.FORMAT_XZ, check=changes.pop('check', lzma.CHECK_CRC64),
                             preset=0, **changes)

    def decode(self, raw, **changes):
        options = dict(maximum_input_bytes=8192, maximum_output_bytes=8192,
                       maximum_expansion_ratio=128, decoder_memory_bytes=16 * 1024 * 1024)
        options.update(changes)
        return decode(raw, **options)

    def denied(self, raw, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            self.decode(raw, **changes)

    def test_public_roundtrip_and_checks(self):
        for check in (lzma.CHECK_CRC64, lzma.CHECK_SHA256):
            raw = self.compressed(record(), check=check)
            result = self.decode(raw)
            self.assertEqual(result.payload, record())
            self.assertEqual(result.compressed_sha256, hashlib.sha256(raw).hexdigest())
            self.assertEqual(result.uncompressed_sha256, hashlib.sha256(record()).hexdigest())
            with self.assertRaises(FrozenInstanceError):
                result.payload = b'X'

    def test_exact_output_boundary(self):
        raw = self.compressed()
        self.assertEqual(self.decode(raw, maximum_output_bytes=9).payload, b'public QP')

    def test_output_overflow_denied(self):
        self.denied(self.compressed(b'Q' * 2000), maximum_output_bytes=1999)

    def test_expansion_budget_denied(self):
        self.denied(self.compressed(b'Q' * 4096), maximum_expansion_ratio=1)

    def test_truncation_denied(self):
        raw = self.compressed()
        for end in (1, 8, len(raw) - 1):
            self.denied(raw[:end])

    def test_trailing_and_concatenated_streams_denied(self):
        raw = self.compressed()
        for extra in (b'Q', b'\x00' * 4, raw):
            self.denied(raw + extra)

    def test_unsupported_container_checks_denied(self):
        for check in (lzma.CHECK_NONE, lzma.CHECK_CRC32):
            self.denied(self.compressed(check=check))

    def test_no_format_autodetection(self):
        self.denied(lzma.compress(b'public', format=lzma.FORMAT_ALONE, preset=0))
        self.denied(b'public non-XZ bytes')

    def test_invalid_inputs_before_decoder_creation(self):
        class Active(bytes):
            def __len__(self):
                raise AssertionError('hostile hook')
        raw = self.compressed()
        for value, options in ((Active(raw), {}), (bytearray(raw), {}),
                               (raw, {'maximum_input_bytes': len(raw) - 1}),
                               (raw, {'maximum_output_bytes': True}),
                               (raw, {'maximum_expansion_ratio': 0}),
                               (raw, {'decoder_memory_bytes': 1024})):
            with patch.object(lzma, 'LZMADecompressor') as create:
                self.denied(value, **options)
                create.assert_not_called()

    def test_declared_decoder_memory_denied(self):
        raw = lzma.compress(b'public', format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64,
                            filters=[{'id': lzma.FILTER_LZMA2, 'dict_size': 2 * 1024 * 1024}])
        self.denied(raw, decoder_memory_bytes=1024 * 1024)

    def test_no_progress_fault_denied(self):
        state = SimpleNamespace(eof=False, needs_input=False)
        state.decompress = lambda *args, **kwargs: b''
        with patch.object(lzma, 'LZMADecompressor', return_value=state):
            self.denied(b'Q')

    def test_iteration_budget_fault_denied(self):
        state = SimpleNamespace(eof=False, needs_input=False)
        state.decompress = lambda *args, **kwargs: b'Q'
        with patch.object(lzma, 'LZMADecompressor', return_value=state):
            self.denied(b'Q')


if __name__ == '__main__':
    unittest.main()
