"""I_Mortal public consistency fixtures; no repository or signature authority."""
import hashlib
import unittest
from dataclasses import FrozenInstanceError

from repository_index import inspect_index_binding


class IndexBindingTests(unittest.TestCase):
    data = b'public compressed-index placeholder'
    path = 'main/binary-amd64/Packages.xz'

    def release(self, *, data=None, size=None, path=None):
        value = self.data if data is None else data
        count = len(value) if size is None else size
        name = self.path if path is None else path
        return ('Origin: PublicFixture\nLabel: PublicFixture\nSuite: fixture\n'
                'Codename: fixture\nDate: Wed, 18 Nov 2026 12:00:00 UTC\n'
                'Architectures: amd64\nComponents: main\nSHA256:\n '
                f'{hashlib.sha256(value).hexdigest()} {count} {name}\n').encode('ascii')

    def check(self, release=None, data=None, path=None, cap=1024):
        return inspect_index_binding(self.release() if release is None else release,
                                     self.data if data is None else data,
                                     expected_path=self.path if path is None else path,
                                     maximum_index_bytes=cap)

    def test_exact_snapshot(self):
        result = self.check(cap=len(self.data))
        self.assertEqual(result.index_bytes, len(self.data))
        self.assertEqual(result.release_sha256, hashlib.sha256(self.release()).hexdigest())
        with self.assertRaises(FrozenInstanceError):
            result.index_path = 'other'

    def test_same_length_substitution(self):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_INDEX_BINDING_DENIED$'):
            self.check(data=b'X' * len(self.data))

    def test_size_substitution(self):
        with self.assertRaises(ValueError):
            self.check(release=self.release(size=len(self.data) + 1))

    def test_different_record(self):
        with self.assertRaises(ValueError):
            self.check(path='main/binary-arm64/Packages.xz')

    def test_transport_cap(self):
        with self.assertRaises(ValueError):
            self.check(cap=len(self.data) - 1)

    def test_active_inputs(self):
        class Hostile(str):
            def __hash__(self):
                raise AssertionError('hook called')
        for kwargs in ({'path': Hostile(self.path)}, {'data': bytearray(self.data)},
                       {'cap': True}, {'cap': 64 * 1024 * 1024 + 1}, {'data': b''}):
            with self.subTest(kwargs=tuple(kwargs)):
                with self.assertRaises(ValueError):
                    self.check(**kwargs)

    def test_path_escape(self):
        for path in ('../Packages.xz', '/Packages.xz', 'main//Packages.xz',
                     'main/./Packages.xz', 'main/%2e%2e/Packages.xz'):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    self.check(path=path)

    def test_malformed_release(self):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_INDEX_BINDING_DENIED$'):
            self.check(release=b'not release metadata')


if __name__ == '__main__':
    unittest.main()
