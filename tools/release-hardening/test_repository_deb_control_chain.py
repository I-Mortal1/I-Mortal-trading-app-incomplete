"""I_Mortal synthetic deb-to-control identity chain; no package execution."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import lzma
import unittest
from unittest.mock import patch

import repository_packages as packages
from test_repository_control_tar import CONTROL, tar_member, archive
from test_repository_deb_envelope import member


class DebControlChainTests(unittest.TestCase):
    def setUp(self):
        self.tar = archive(tar_member('control', CONTROL),
                           tar_member('postinst', b'public inert placeholder\n', mode=0o755))

    def deb(self, name='control.tar', body=None):
        return (b'!<arch>\n' + member('debian-binary', b'2.0\n')
                + member(name, self.tar if body is None else body) + member('data.tar.xz', b'public opaque data'))

    def expected(self, raw):
        relation = packages.PublicPackageRelation('depends', 'public-support', '>=', '1.0')
        return packages.PackageArchiveRecord('public-fixture', '1.0-1', 'amd64',
            'pool/public.deb', len(raw), hashlib.sha256(raw).hexdigest(), (relation,))

    def inspect(self, raw, expected=None, **changes):
        options = dict(expected_record=self.expected(raw) if expected is None else expected,
            maximum_archive_bytes=16384, maximum_control_compressed_bytes=8192,
            maximum_data_compressed_bytes=8192, maximum_control_tar_bytes=8192,
            maximum_expansion_ratio=128, decoder_memory_bytes=16 * 1024 * 1024,
            maximum_control_file_bytes=4096, maximum_control_member_bytes=4096, maximum_control_members=16)
        options.update(changes)
        return packages.inspect_public_deb_control(raw, **options)

    def denied(self, raw, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            self.inspect(raw, **changes)

    def test_plain_control_exact_identity_no_codec(self):
        raw = self.deb()
        with patch.object(packages, 'decompress_public_index_xz') as decode:
            result = self.inspect(raw)
            decode.assert_not_called()
        self.assertEqual(result.control.package, 'public-fixture')
        self.assertEqual(result.control.maintainer_script_names, ('postinst',))
        with self.assertRaises(FrozenInstanceError):
            result.control = None

    def test_xz_control_exact_identity(self):
        compressed = lzma.compress(self.tar, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=0)
        result = self.inspect(self.deb('control.tar.xz', compressed))
        self.assertEqual(result.control.tar_sha256, hashlib.sha256(self.tar).hexdigest())

    def test_identity_substitution(self):
        raw = self.deb()
        expected = self.expected(raw)
        for change in ({'package': 'other'}, {'version': '1.0-2'}, {'architecture': 'arm64'}):
            self.denied(raw, expected=replace(expected, **change))

    def test_relation_substitution(self):
        raw = self.deb()
        wrong = packages.PublicPackageRelation('depends', 'public-support', '>=', '2.0')
        self.denied(raw, expected=replace(self.expected(raw), relations=(wrong,)))

    def test_outer_digest_failure_before_codec(self):
        raw = self.deb('control.tar.xz', b'public placeholder')
        with patch.object(packages, 'decompress_public_index_xz') as decode:
            self.denied(raw, expected=replace(self.expected(raw), archive_sha256='0' * 64))
            decode.assert_not_called()

    def test_unsupported_compression_labels_without_fallback(self):
        for name in ('control.tar.gz', 'control.tar.zst'):
            with patch.object(packages, 'decompress_public_index_xz') as decode:
                self.denied(self.deb(name, b'public placeholder'))
                decode.assert_not_called()

    def test_invalid_xz_does_not_autodetect_tar(self):
        self.denied(self.deb('control.tar.xz'))

    def test_unsupported_record_relations_deny(self):
        raw = self.deb()
        self.denied(raw, expected=replace(self.expected(raw), relations_supported=False))

    def test_inner_link_denial_after_outer_hash(self):
        self.denied(self.deb(body=archive(tar_member('control', CONTROL, kind=b'2'))))

    def test_malformed_limits_deny_even_without_compression(self):
        raw = self.deb()
        for change in ({'maximum_expansion_ratio': True}, {'decoder_memory_bytes': 0},
                       {'maximum_control_members': False}, {'maximum_control_tar_bytes': 512}):
            self.denied(raw, **change)


if __name__ == '__main__':
    unittest.main()
