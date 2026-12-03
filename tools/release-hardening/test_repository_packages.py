"""I_Mortal public Packages/archive consistency fixtures; no package operations."""
from dataclasses import FrozenInstanceError
import hashlib
import unittest

from repository_packages import parse_public_packages, match_public_archive_record, inspect_public_archive

DATA = b'public archive fixture'
DIGEST = hashlib.sha256(DATA).hexdigest()


def record(package='public-fixture', version='1.0-1', filename='pool/main/p/public/public-fixture_1.0-1_amd64.deb', **changes):
    values = dict(Package=package, Version=version, Architecture='amd64', Filename=filename,
                  Size=str(len(DATA)), SHA256=DIGEST)
    values.update(changes)
    return ''.join(f'{key}: {value}\n' for key, value in values.items()).encode('utf-8') + b'\n'


class PackageTests(unittest.TestCase):
    def denied(self, raw):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            parse_public_packages(raw)

    def test_exact_immutable_record(self):
        result = parse_public_packages(record())
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.index_sha256, hashlib.sha256(record()).hexdigest())
        self.assertEqual(result.records[0].archive_sha256, DIGEST)
        with self.assertRaises(FrozenInstanceError):
            result.records[0].version = '2'

    def test_unicode_description_is_data_only(self):
        raw = record().rstrip(b'\n') + '\nDescription: naïve public text\n continuation\n .\n\n'.encode('utf-8')
        result = parse_public_packages(raw)
        self.assertEqual(result.records[0].package, 'public-fixture')
        self.assertFalse(hasattr(result.records[0], 'description'))

    def test_case_variant_duplicate_fields(self):
        self.denied(record().rstrip(b'\n') + b'\npackage: other\n\n')

    def test_each_missing_required_field(self):
        for name in (b'Package', b'Version', b'Architecture', b'Filename', b'Size', b'SHA256'):
            self.denied(b'\n'.join(line for line in record().split(b'\n') if not line.startswith(name + b':')))

    def test_required_field_continuations(self):
        for name in (b'Package', b'Version', b'Architecture', b'Filename', b'Size', b'SHA256'):
            lines = record().split(b'\n')
            self.denied(b'\n'.join(line + (b'\n injected' if line.startswith(name + b':') else b'') for line in lines))

    def test_duplicate_identity(self):
        self.denied(record() + record(filename='pool/main/p/public/other.deb'))

    def test_duplicate_archive_path(self):
        self.denied(record() + record(package='other-public'))

    def test_unsafe_paths(self):
        for path in ('/pool/a.deb', 'pool/../a.deb', 'pool//a.deb', 'pool/./a.deb',
                     'pool/%2e%2e/a.deb', 'https://public.invalid/a.deb', 'pool/a\\b.deb', 'pool/a.tar'):
            self.denied(record(filename=path))

    def test_safe_tilde_archive_path(self):
        filename = 'pool/main/p/public/public-fixture_1.0~rc1_amd64.deb'
        raw = record(version='1.0~rc1', filename=filename)
        parsed = parse_public_packages(raw).records[0]
        self.assertEqual((parsed.version, parsed.filename), ('1.0~rc1', filename))
        matched = match_public_archive_record(raw, package='public-fixture', version='1.0~rc1',
            architecture='amd64', filename=filename, archive_bytes=len(DATA), archive_sha256=DIGEST)
        self.assertEqual(matched.filename, filename)

    def test_size_digest_and_identity_shapes(self):
        for changes in ({'Size': '0'}, {'Size': '01'}, {'Size': '-1'},
                        {'Size': '9007199254740992'}, {'SHA256': 'g' * 64},
                        {'SHA256': DIGEST.upper()}, {'Architecture': 'amd64 extra'},
                        {'Package': 'Public'}, {'Version': '1/2'}):
            self.denied(record(**changes))
        self.assertEqual(parse_public_packages(record(Size='9007199254740991')).records[0].archive_bytes,
                         9007199254740991)

    def test_index_and_line_bounds(self):
        self.denied(b'Q' * (8 * 1024 * 1024 + 1))
        self.denied(record().rstrip(b'\n') + b'\nDescription: ' + b'Q' * 4097 + b'\n')
        self.denied(b'\n' * 65536)

    def test_encoding_controls_and_truncation(self):
        for raw in (record()[:-2], record() + b'\xff\n', record() + b'\x00\n',
                    record().replace(b'Package:', b'Package:\r')):
            self.denied(raw)

    def test_active_input_types(self):
        class Active(bytes):
            def __len__(self):
                raise AssertionError('hostile hook')
        for raw in (Active(record()), bytearray(record()), memoryview(record())):
            self.denied(raw)

    def test_exact_record_substitution_denials(self):
        expected = dict(package='public-fixture', version='1.0-1', architecture='amd64',
                        filename='pool/main/p/public/public-fixture_1.0-1_amd64.deb',
                        archive_bytes=len(DATA), archive_sha256=DIGEST)
        self.assertEqual(match_public_archive_record(record(), **expected).archive_sha256, DIGEST)
        for change in ({'package': 'other'}, {'version': '2.0'}, {'architecture': 'arm64'},
                       {'filename': 'pool/main/p/public/other.deb'}, {'archive_bytes': len(DATA) + 1},
                       {'archive_sha256': 'a' * 64}):
            with self.assertRaises(ValueError):
                match_public_archive_record(record(), **{**expected, **change})

    def test_exact_archive_digest_and_size(self):
        result = inspect_public_archive(DATA, expected_bytes=len(DATA), expected_sha256=DIGEST, maximum_bytes=len(DATA))
        self.assertEqual(result.archive_sha256, DIGEST)
        with self.assertRaises(FrozenInstanceError):
            result.archive_bytes = 0
        for raw in (b'X' * len(DATA), DATA + b'X'):
            with self.assertRaises(ValueError):
                inspect_public_archive(raw, expected_bytes=len(DATA), expected_sha256=DIGEST, maximum_bytes=1024)

    def test_archive_invalid_types_and_budgets(self):
        expected = dict(expected_bytes=len(DATA), expected_sha256=DIGEST, maximum_bytes=1024)
        for changes in ({'expected_bytes': True}, {'maximum_bytes': len(DATA) - 1},
                        {'maximum_bytes': 64 * 1024 * 1024 + 1}, {'expected_sha256': 'wrong'}):
            with self.assertRaises(ValueError):
                inspect_public_archive(DATA, **{**expected, **changes})
        with self.assertRaises(ValueError):
            inspect_public_archive(bytearray(DATA), **expected)

    def test_record_and_field_count_bounds(self):
        raw = b''.join(record(package=f'public{i}', filename=f'pool/main/p/public/p{i}.deb') for i in range(4097))
        self.denied(raw)
        self.denied(record().rstrip(b'\n') + b'\n' + b''.join(f'X{i}: public\n'.encode() for i in range(123)) + b'\n')


if __name__ == '__main__':
    unittest.main()
