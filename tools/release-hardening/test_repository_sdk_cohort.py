"""I_Mortal synthetic SDK metadata only; no real packages or authority."""
from dataclasses import FrozenInstanceError
import unittest

from repository_packages import inspect_public_sdk_cohort, parse_public_packages
from test_repository_packages import DATA, DIGEST, record


class CohortTests(unittest.TestCase):
    def setUp(self):
        core = ('libc6', 'libc-bin', 'libc6-dev', 'libc-dev-bin')
        self.versions = {name: '2.39-0ubuntu8.12' for name in core}
        self.versions.update({'libgcc-s1': '14.2.0-1', 'public-support': '1.0'})
        self.relations = {
            'libc6': {'Depends': 'libgcc-s1 (>= 14.0)', 'Pre-Depends': 'public-support (>= 1.0)'},
            'libc-bin': {'Depends': 'libc6 (>= 2.39)'},
            'libc6-dev': {'Depends': 'libc6 (= 2.39-0ubuntu8.12), libc-dev-bin (= 2.39-0ubuntu8.12)'},
            'libc-dev-bin': {'Depends': 'libc6 (>= 2.39)'},
            'libgcc-s1': {'Depends': 'libc6 (>= 2.38)'}}
        self.rows = tuple((name, version, 'amd64', self.filename(name), len(DATA), DIGEST)
                          for name, version in self.versions.items())
        self.floors = tuple((name, '2.39-0ubuntu8.12' if name in core else
                            '14.0' if name == 'libgcc-s1' else '1.0') for name in self.versions)

    def filename(self, name):
        return f'pool/main/p/public/{name}_public_amd64.deb'

    def raw(self, omit=()):
        return b''.join(record(package=name, version=version, filename=self.filename(name),
                               **self.relations.get(name, {}))
                        for name, version in self.versions.items() if name not in omit)

    def call(self, raw=None, **changes):
        options = dict(expected_rows=self.rows, minimum_versions=self.floors, architecture='amd64')
        options.update(changes)
        return inspect_public_sdk_cohort(self.raw() if raw is None else raw, **options)

    def denied(self, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            self.call(**changes)

    def test_exact_supported_cohort_is_untrusted(self):
        result = self.call()
        self.assertEqual(len(result.records), 6)
        self.assertFalse(hasattr(result, 'accepted'))
        with self.assertRaises(FrozenInstanceError):
            result.index_sha256 = '0' * 64

    def test_missing_actual_record(self):
        self.denied(raw=self.raw(omit=('public-support',)))

    def test_required_core_cannot_be_omitted(self):
        for name in ('libc6', 'libc-bin', 'libc6-dev', 'libc-dev-bin', 'libgcc-s1'):
            self.denied(expected_rows=tuple(row for row in self.rows if row[0] != name),
                        minimum_versions=tuple(pair for pair in self.floors if pair[0] != name))

    def test_dependency_must_be_explicitly_selected(self):
        self.denied(expected_rows=self.rows[:-1], minimum_versions=self.floors[:-1])

    def test_explicit_security_floor(self):
        floors = tuple((name, '2.39-0ubuntu8.13' if name == 'libc6' else version)
                       for name, version in self.floors)
        self.denied(minimum_versions=floors)

    def test_mixed_glibc_versions(self):
        rows = tuple((row[0], '2.39-0ubuntu8.11', *row[2:]) if row[0] == 'libc-bin' else row
                     for row in self.rows)
        self.versions['libc-bin'] = '2.39-0ubuntu8.11'
        self.denied(expected_rows=rows)

    def test_required_version_incompatibility(self):
        self.relations['libc6-dev']['Depends'] = 'libc6 (= 2.39-0ubuntu8.11)'
        self.denied()

    def test_predependency_incompatibility(self):
        self.relations['libc6']['Pre-Depends'] = 'public-support (>= 2.0)'
        self.denied()

    def test_matching_conflict(self):
        self.relations['libc-bin']['Conflicts'] = 'public-support'
        self.denied()

    def test_breaks_is_version_sensitive(self):
        self.relations['libc-bin']['Breaks'] = 'public-support (<< 2.0)'
        self.denied()
        self.relations['libc-bin']['Breaks'] = 'public-support (>= 2.0)'
        self.assertEqual(len(self.call().records), 6)

    def test_unsupported_selected_relations_deny(self):
        for relation in ('libgcc-s1 | other', 'libgcc-s1:any', 'libgcc-s1 [amd64]',
                         'libgcc-s1 (>= 1) <profile>'):
            self.relations['libc6']['Depends'] = relation
            self.denied()

    def test_unsupported_unselected_relation_is_flagged(self):
        raw = self.raw() + record(package='unselected-public', filename='pool/main/p/public/other.deb',
                                  Depends='unknown | other')
        extra = parse_public_packages(raw).records[-1]
        self.assertFalse(extra.relations_supported)
        self.assertEqual(extra.relations, ())
        self.assertEqual(len(self.call(raw=raw).records), 6)

    def test_duplicate_name_and_wrong_core_architecture(self):
        self.denied(expected_rows=self.rows + (self.rows[0],), minimum_versions=self.floors + (self.floors[0],))
        rows = ((self.rows[0][0], self.rows[0][1], 'all', *self.rows[0][3:]), *self.rows[1:])
        self.denied(expected_rows=rows)

    def test_floors_cannot_be_omitted_or_duplicated(self):
        self.denied(minimum_versions=self.floors[:-1])
        self.denied(minimum_versions=(self.floors[0], *self.floors[:-1]))

    def test_archive_record_substitution(self):
        self.versions['libgcc-s1'] = '14.2.0-2'
        self.denied()

    def test_active_or_oversized_manifest(self):
        class Active(tuple):
            def __len__(self):
                raise AssertionError('hostile hook')
        self.denied(expected_rows=Active(self.rows))
        self.denied(minimum_versions=list(self.floors))
        self.denied(expected_rows=self.rows * 22, minimum_versions=self.floors * 22)


if __name__ == '__main__':
    unittest.main()
