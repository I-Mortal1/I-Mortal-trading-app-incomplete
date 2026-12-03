"""I_Mortal synthetic portable data-tar inventory; no extraction or execution."""
from dataclasses import FrozenInstanceError
import hashlib
import unittest

from repository_packages import inspect_public_data_tar
from test_repository_control_tar import tar_member, archive


class DataTarTests(unittest.TestCase):
    def inspect(self, raw, **changes):
        options = dict(allowed_prefixes=('usr/include', 'usr/lib', 'usr/bin'), maximum_tar_bytes=16384,
                       maximum_members=16, maximum_file_bytes=4096, maximum_total_file_bytes=8192)
        options.update(changes)
        return inspect_public_data_tar(raw, **options)

    def denied(self, raw, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            self.inspect(raw, **changes)

    def test_exact_inventory_offsets_and_immutability(self):
        raw = archive(tar_member('usr/include/public.h', b'public header'),
                      tar_member('usr/bin/public-tool', b'inert public bytes', mode=0o755))
        result = self.inspect(raw)
        self.assertEqual(result.total_file_bytes, len(b'public headerinert public bytes'))
        for item in result.members:
            data = raw[item.offset:item.offset + item.member_bytes]
            self.assertEqual(item.member_sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(result.members[1].mode, 0o755)
        with self.assertRaises(FrozenInstanceError):
            result.members[0].path = 'other'

    def test_root_ancestor_directories_and_dot_prefix(self):
        raw = archive(tar_member('./', b'', kind=b'5'), tar_member('usr/', b'', kind=b'5'),
                      tar_member('./usr/lib/', b'', kind=b'5'), tar_member('./usr/lib/public.so', b'QP'))
        self.assertEqual([item.path for item in self.inspect(raw).members], ['.', 'usr', 'usr/lib', 'usr/lib/public.so'])

    def test_outside_supplied_prefix(self):
        self.denied(archive(tar_member('etc/public.conf', b'public')))
        self.denied(archive(tar_member('usr/lib', b'public')))

    def test_traversal_encoded_absolute_and_empty_parts(self):
        for path in ('/usr/lib/public.so', 'usr/lib/../public.so', 'usr//lib/public.so',
                     '././usr/lib/public.so', 'usr/lib/%2e%2e/public.so', 'usr/lib/a\\b', 'C:/public'):
            self.denied(archive(tar_member(path, b'QP')))

    def test_portable_device_whiteout_and_trailing_aliases(self):
        for path in ('usr/lib/CON', 'usr/lib/nul.txt', 'usr/lib/COM1.h', 'usr/lib/.wh.public',
                     'usr/lib/public.', 'usr/lib/public '):
            self.denied(archive(tar_member(path, b'QP')))

    def test_links_devices_and_extended_types(self):
        for kind in (b'1', b'2', b'3', b'4', b'6', b'7', b'x', b'g', b'L', b'S'):
            self.denied(archive(tar_member('usr/lib/public.so', b'', kind=kind)))

    def test_duplicate_canonical_path(self):
        self.denied(archive(tar_member('usr/lib/public.so', b'Q'), tar_member('./usr/lib/public.so', b'P')))

    def test_file_and_implicit_directory_case_aliases(self):
        for pair in (('usr/lib/Public.so', 'usr/lib/public.so'), ('usr/Lib/a', 'usr/lib/b')):
            self.denied(archive(*(tar_member(name, b'Q') for name in pair)), allowed_prefixes=('usr',))

    def test_ancestor_file_collisions_in_both_orders(self):
        first = tar_member('usr/lib/public', b'Q')
        second = tar_member('usr/lib/public/child', b'P')
        self.denied(archive(first, second))
        self.denied(archive(second, first))
        self.denied(archive(tar_member('usr/lib/public', b'', kind=b'5'), first))

    def test_member_aggregate_count_and_input_bounds(self):
        raw = archive(tar_member('usr/lib/a', b'QQQ'), tar_member('usr/lib/b', b'PPP'))
        self.denied(raw, maximum_file_bytes=2)
        self.denied(raw, maximum_total_file_bytes=5)
        self.denied(raw, maximum_members=1)
        self.denied(raw, maximum_tar_bytes=len(raw) - 1)

    def test_checksum_format_privileged_mode_and_link_field(self):
        raw = bytearray(archive(tar_member('usr/lib/public.so', b'Q')))
        raw[0] = ord('X')
        self.denied(bytes(raw))
        for changes in ({'mode': 0o4644}, {'magic': b'ustar ', 'version': b' \0'},
                        {'link': 'other'}, {'device': 1}, {'size_field': b'\x80' + b'\0' * 11}):
            self.denied(archive(tar_member('usr/lib/public.so', b'Q', **changes)))

    def test_padding_terminal_and_empty_archive(self):
        raw = archive(tar_member('usr/lib/public.so', b'Q'))
        self.denied(raw[:-512])
        self.denied(raw + b'X' * 512)
        changed = bytearray(raw)
        changed[513] = 1
        self.denied(bytes(changed))
        self.denied(b'\0' * 1024)

    def test_ustar_prefix_and_depth_bound(self):
        raw = archive(tar_member('public.h', b'Q', prefix='usr/include'))
        self.assertEqual(self.inspect(raw).members[0].path, 'usr/include/public.h')
        self.denied(archive(tar_member('usr/' + '/'.join(['a'] * 32), b'Q')), allowed_prefixes=('usr',))

    def test_directory_shape_and_ambiguous_trailing_slashes(self):
        self.denied(archive(tar_member('usr/lib/', b'Q', kind=b'5')))
        self.denied(archive(tar_member('usr///', b'', kind=b'5')))
        self.denied(archive(tar_member('.', b'Q')))

    def test_active_inputs_and_boolean_limits(self):
        class Active(bytes):
            def __len__(self):
                raise AssertionError('hostile hook')
        raw = archive(tar_member('usr/lib/public.so', b'Q'))
        self.denied(Active(raw))
        self.denied(raw, maximum_members=True)
        self.denied(raw, allowed_prefixes=['usr/lib'])

    def test_prefix_duplicates_and_unsafe_prefixes(self):
        raw = archive(tar_member('usr/lib/public.so', b'Q'))
        for prefixes in ((), ('usr/lib', 'USR/LIB'), ('../usr',), ('/',), ('usr//lib',)):
            self.denied(raw, allowed_prefixes=prefixes)


if __name__ == '__main__':
    unittest.main()
