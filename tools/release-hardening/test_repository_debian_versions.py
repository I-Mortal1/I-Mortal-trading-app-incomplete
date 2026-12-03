"""I_Mortal public version-order fixtures; no native tool or package effects."""
import json
from pathlib import Path
import unittest

from repository_packages import compare_public_debian_versions as compare, parse_public_packages
from test_repository_packages import record


class VersionTests(unittest.TestCase):
    def test_public_reference_pairs_both_directions(self):
        pairs = json.loads(Path(__file__).with_name('version-pairs.json').read_text(encoding='utf-8'))
        self.assertEqual(len(pairs), 32)
        for left, right, expected in pairs:
            with self.subTest(left=left, right=right):
                self.assertEqual(compare(left, right), expected)
                self.assertEqual(compare(right, left), -expected)

    def test_policy_tilde_order(self):
        ordered = ['1.0~~', '1.0~~a', '1.0~', '1.0', '1.0a']
        for left, right in zip(ordered, ordered[1:]):
            self.assertEqual(compare(left, right), -1)

    def test_invalid_and_unsupported_versions(self):
        for value in ('', 'a', ':1', 'x:1', '1:', '1:2:3', '1-', '1_2',
                      '1/2', '1 2', '1\n', '2147483648:1', '9' * 100 + ':1'):
            with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
                compare(value, '1')

    def test_active_types_never_compare(self):
        class Active(str):
            def __len__(self):
                raise AssertionError('hostile hook')
            def __lt__(self, other):
                raise AssertionError('hostile hook')
        for value in (Active('1'), b'1', True, None):
            with self.assertRaises(ValueError):
                compare(value, '1')
            with self.assertRaises(ValueError):
                compare('1', value)

    def test_package_records_use_version_grammar(self):
        for value in ('1-', '1:2:3', '2147483648:1'):
            with self.assertRaises(ValueError):
                parse_public_packages(record(version=value))

    def test_bounded_numeric_runs(self):
        self.assertEqual(compare('1' * 512, '1' * 512), 0)
        self.assertEqual(compare('1' * 511, '1' * 512), -1)
        with self.assertRaises(ValueError):
            compare('1' * 513, '1')


if __name__ == '__main__':
    unittest.main()
