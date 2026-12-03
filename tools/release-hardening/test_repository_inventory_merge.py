"""I_Mortal public package/inventory merges; no writes, extraction or scripts."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import lzma
import unittest
from unittest.mock import patch

import repository_packages as packages
from test_repository_control_tar import CONTROL, tar_member, archive
from test_repository_deb_envelope import member


class InventoryMergeTests(unittest.TestCase):
    def tar_inventory(self, *members, prefixes=('usr/lib',)):
        return packages.inspect_public_data_tar(archive(*members), allowed_prefixes=prefixes,
            maximum_tar_bytes=16384, maximum_members=16, maximum_file_bytes=4096,
            maximum_total_file_bytes=8192)

    def merge(self, *inventories, **changes):
        options = dict(maximum_total_members=32, maximum_total_file_bytes=16384)
        options.update(changes)
        return packages.merge_public_data_inventories(tuple(inventories), **options)

    def denied_merge(self, *inventories, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            self.merge(*inventories, **changes)

    def deb(self, *, xz=False, data_name=None, data=None):
        control = archive(tar_member('control', CONTROL))
        data = archive(tar_member('usr/lib/public.so', b'public inert bytes')) if data is None else data
        control_name, actual_data_name = 'control.tar', 'data.tar'
        if xz:
            control = lzma.compress(control, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=0)
            data = lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=0)
            control_name, actual_data_name = 'control.tar.xz', 'data.tar.xz'
        return (b'!<arch>\n' + member('debian-binary', b'2.0\n') + member(control_name, control)
                + member(data_name or actual_data_name, data))

    def inspect_deb(self, raw, **changes):
        relation = packages.PublicPackageRelation('depends', 'public-support', '>=', '1.0')
        expected = packages.PackageArchiveRecord('public-fixture', '1.0-1', 'amd64',
            'pool/public.deb', len(raw), hashlib.sha256(raw).hexdigest(), (relation,))
        options = dict(expected_record=expected, allowed_prefixes=('usr/lib',), maximum_archive_bytes=32768,
            maximum_control_compressed_bytes=8192, maximum_data_compressed_bytes=8192,
            maximum_control_tar_bytes=8192, maximum_data_tar_bytes=8192, maximum_expansion_ratio=128,
            decoder_memory_bytes=16 * 1024 * 1024, maximum_control_file_bytes=4096,
            maximum_control_member_bytes=4096, maximum_control_members=16,
            maximum_data_file_bytes=4096, maximum_data_members=16, maximum_total_file_bytes=8192)
        options.update(changes)
        return packages.inspect_public_deb_inventory(raw, **options)

    def test_plain_package_inventory(self):
        result = self.inspect_deb(self.deb())
        self.assertEqual(result.package.control.package, 'public-fixture')
        self.assertEqual(result.data.members[0].path, 'usr/lib/public.so')
        self.assertEqual(result.data.total_file_bytes, len(b'public inert bytes'))
        with self.assertRaises(FrozenInstanceError):
            result.data = None

    def test_xz_package_inventory(self):
        self.assertEqual(self.inspect_deb(self.deb(xz=True)).data.members[0].path, 'usr/lib/public.so')

    def test_unqualified_data_codec_no_fallback(self):
        for name in ('data.tar.gz', 'data.tar.zst'):
            with patch.object(packages, 'decompress_public_index_xz') as decode:
                with self.assertRaises(ValueError):
                    self.inspect_deb(self.deb(data_name=name))
                decode.assert_not_called()

    def test_unsafe_data_after_valid_outer_control(self):
        for item in (tar_member('usr/lib/../public.so', b'Q'),
                     tar_member('usr/lib/public.so', b'', kind=b'2')):
            with self.assertRaises(ValueError):
                self.inspect_deb(self.deb(data=archive(item)))

    def test_malformed_data_config_before_control_processing(self):
        raw = self.deb(xz=True)
        for change in ({'allowed_prefixes': ['usr/lib']}, {'allowed_prefixes': ('../usr',)},
                       {'maximum_data_members': True}, {'maximum_total_file_bytes': 0}):
            with patch.object(packages, 'inspect_public_deb_control') as inspect:
                with self.assertRaises(ValueError):
                    self.inspect_deb(raw, **change)
                inspect.assert_not_called()

    def test_shared_directory_merge_keeps_source_identity(self):
        first = self.tar_inventory(tar_member('usr/lib/', b'', kind=b'5', mode=0o755), tar_member('usr/lib/a', b'QQQ'))
        second = self.tar_inventory(tar_member('usr/lib/', b'', kind=b'5', mode=0o755), tar_member('usr/lib/b', b'PP'))
        result = self.merge(first, second)
        self.assertEqual((len(result.members), result.total_file_bytes), (3, 5))
        self.assertEqual([item.source_index for item in result.members], [0, 0, 1])
        self.assertEqual(result.source_tar_sha256, (first.tar_sha256, second.tar_sha256))

    def test_identical_regular_files_cannot_overlap(self):
        first = self.tar_inventory(tar_member('usr/lib/public', b'Q'))
        self.denied_merge(first, first)

    def test_cross_package_case_aliases(self):
        for left, right in (('usr/lib/Public', 'usr/lib/public'), ('usr/Lib/a', 'usr/lib/b')):
            first = self.tar_inventory(tar_member(left, b'Q'), prefixes=('usr',))
            second = self.tar_inventory(tar_member(right, b'P'), prefixes=('usr',))
            self.denied_merge(first, second)

    def test_cross_package_ancestor_conflict_both_orders(self):
        first = self.tar_inventory(tar_member('usr/lib/public', b'Q'))
        second = self.tar_inventory(tar_member('usr/lib/public/child', b'P'))
        self.denied_merge(first, second)
        self.denied_merge(second, first)

    def test_shared_directory_mode_conflict(self):
        first = self.tar_inventory(tar_member('usr/lib/', b'', kind=b'5', mode=0o755))
        second = self.tar_inventory(tar_member('usr/lib/', b'', kind=b'5', mode=0o775))
        self.denied_merge(first, second)

    def test_aggregate_member_and_byte_bounds(self):
        first = self.tar_inventory(tar_member('usr/lib/a', b'QQQ'))
        second = self.tar_inventory(tar_member('usr/lib/b', b'PPP'))
        self.denied_merge(first, second, maximum_total_file_bytes=5)
        self.denied_merge(first, second, maximum_total_members=1)

    def test_forged_totals_and_member_types_deny(self):
        first = self.tar_inventory(tar_member('usr/lib/a', b'Q'))
        self.denied_merge(replace(first, total_file_bytes=2))
        self.denied_merge(replace(first, members=(replace(first.members[0], kind='symlink'),)))

    def test_duplicate_directory_inside_one_observation_deny(self):
        first = self.tar_inventory(tar_member('usr/lib/', b'', kind=b'5', mode=0o755))
        self.denied_merge(replace(first, members=first.members * 2))

    def test_active_paths_and_privileged_modes_deny(self):
        class Active(str):
            def __eq__(self, other):
                raise AssertionError('hostile hook')
        first = self.tar_inventory(tar_member('usr/lib/a', b'Q'))
        for item in (replace(first.members[0], path=Active('usr/lib/a')),
                     replace(first.members[0], mode=0o4644)):
            self.denied_merge(replace(first, members=(item,)))


if __name__ == '__main__':
    unittest.main()
