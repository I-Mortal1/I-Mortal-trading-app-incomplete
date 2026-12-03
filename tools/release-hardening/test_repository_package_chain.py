"""I_Mortal synthetic Release/XZ/Packages/archive composition, no repository IO."""
from dataclasses import FrozenInstanceError
import hashlib
import lzma
import unittest
from unittest.mock import patch

import repository_packages as packages
from test_repository_packages import DATA, DIGEST, record


class ChainTests(unittest.TestCase):
    def setUp(self):
        self.plain = record()
        self.xz = lzma.compress(self.plain, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=0)
        self.options = dict(expected_origin='Public', expected_label='Public', expected_suite='fixture',
            expected_codename='fixture', component='main', index_architecture='amd64',
            package='public-fixture', version='1.0-1', package_architecture='amd64',
            filename='pool/main/p/public/public-fixture_1.0-1_amd64.deb',
            archive_bytes=len(DATA), archive_sha256=DIGEST, now=1700000001,
            maximum_release_age_seconds=600, maximum_future_skew_seconds=0,
            maximum_index_input_bytes=8192, maximum_index_output_bytes=8192,
            maximum_expansion_ratio=128, decoder_memory_bytes=16 * 1024 * 1024,
            maximum_archive_bytes=1024)

    def release(self, *, plain_digest=None, plain_size=None, include_plain=True):
        rows = [f' {hashlib.sha256(self.xz).hexdigest()} {len(self.xz)} main/binary-amd64/Packages.xz\n']
        if include_plain:
            rows.append(f' {plain_digest or hashlib.sha256(self.plain).hexdigest()} '
                        f'{len(self.plain) if plain_size is None else plain_size} main/binary-amd64/Packages\n')
        return ('Origin: Public\nLabel: Public\nSuite: fixture\nCodename: fixture\n'
                'Date: Tue, 14 Nov 2023 22:13:20 UTC\nArchitectures: amd64\nComponents: main\nSHA256:\n'
                + ''.join(rows)).encode('ascii')

    def call(self, *, release=None, compressed=None, archive=DATA, **changes):
        return packages.inspect_public_package_chain(
            self.release() if release is None else release,
            self.xz if compressed is None else compressed, archive, **{**self.options, **changes})

    def denied(self, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            self.call(**changes)

    def test_exact_public_chain_is_not_admission(self):
        result = self.call()
        self.assertEqual(result.archive.archive_sha256, DIGEST)
        self.assertEqual(result.compressed_index_sha256, hashlib.sha256(self.xz).hexdigest())
        self.assertEqual(result.uncompressed_index_sha256, hashlib.sha256(self.plain).hexdigest())
        self.assertFalse(hasattr(result, 'verified'))
        with self.assertRaises(FrozenInstanceError):
            result.release_sha256 = '0' * 64

    def test_compressed_substitution_before_codec(self):
        with patch.object(packages, 'decompress_public_index_xz') as decode:
            self.denied(compressed=b'X' * len(self.xz))
            decode.assert_not_called()

    def test_uncompressed_digest_substitution(self):
        self.denied(release=self.release(plain_digest='0' * 64))

    def test_missing_uncompressed_binding(self):
        self.denied(release=self.release(include_plain=False))

    def test_scope_denied_before_codec(self):
        for change in ({'expected_origin': 'Other'}, {'expected_label': 'Other'},
                       {'expected_suite': 'other'}, {'expected_codename': 'other'},
                       {'component': 'other'}, {'index_architecture': 'arm64'}):
            with patch.object(packages, 'decompress_public_index_xz') as decode:
                self.denied(**change)
                decode.assert_not_called()

    def test_expiry_denied_before_codec(self):
        with patch.object(packages, 'decompress_public_index_xz') as decode:
            self.denied(now=1700000600)
            decode.assert_not_called()

    def test_exact_package_expectation_substitution(self):
        for change in ({'package': 'other'}, {'version': '2'}, {'package_architecture': 'all'},
                       {'filename': 'pool/main/p/public/other.deb'}, {'archive_bytes': len(DATA) + 1},
                       {'archive_sha256': '0' * 64}):
            self.denied(**change)

    def test_received_archive_substitution(self):
        self.denied(archive=b'X' * len(DATA))

    def test_decompression_output_cap(self):
        self.denied(maximum_index_output_bytes=len(self.plain) - 1)

    def test_uncompressed_size_substitution(self):
        self.denied(release=self.release(plain_size=len(self.plain) + 1))

    def test_bound_hashes_do_not_accept_duplicate_records(self):
        self.plain = record() + record()
        self.xz = lzma.compress(self.plain, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=0)
        self.denied()

    def test_archive_budget_denied_before_codec(self):
        with patch.object(packages, 'decompress_public_index_xz') as decode:
            self.denied(maximum_archive_bytes=len(DATA) - 1)
            decode.assert_not_called()


if __name__ == '__main__':
    unittest.main()
