"""I_Mortal hand-built ustar fixtures; no tar library, extraction or scripts."""
from dataclasses import FrozenInstanceError
import hashlib
import unittest

from repository_packages import inspect_public_control_tar

CONTROL = ('Package: public-fixture\nVersion: 1.0-1\nArchitecture: amd64\n'
           'Depends: public-support (>= 1.0)\nDescription: naïve public data\n continuation\n').encode('utf-8')
RELATIONS = (('depends', 'public-support', '>=', '1.0'),)


def tar_member(name, body, *, kind=b'0', mode=0o644, prefix='', link='', magic=b'ustar\x00',
               version=b'00', device=0, size_field=None):
    header = bytearray(512)
    def field(offset, width, value):
        assert len(value) <= width
        header[offset:offset + len(value)] = value
    field(0, 100, name.encode('ascii'))
    field(100, 8, f'{mode:07o}\0'.encode())
    field(108, 8, b'0000000\0')
    field(116, 8, b'0000000\0')
    field(124, 12, f'{len(body):011o}\0'.encode() if size_field is None else size_field)
    field(136, 12, b'00000000000\0')
    header[148:156] = b' ' * 8
    field(156, 1, kind)
    field(157, 100, link.encode('ascii'))
    field(257, 6, magic)
    field(263, 2, version)
    field(329, 8, f'{device:07o}\0'.encode())
    field(337, 8, b'0000000\0')
    field(345, 155, prefix.encode('ascii'))
    header[148:156] = f'{sum(header):06o}\0 '.encode()
    return bytes(header) + body + b'\0' * (-len(body) % 512)


def archive(*members):
    return b''.join(members) + b'\0' * 1024


class ControlTarTests(unittest.TestCase):
    def inspect(self, raw, **changes):
        options = dict(expected_package='public-fixture', expected_version='1.0-1',
                       expected_architecture='amd64', expected_relations=RELATIONS,
                       maximum_tar_bytes=8192, maximum_control_bytes=4096,
                       maximum_member_bytes=4096, maximum_members=16)
        options.update(changes)
        return inspect_public_control_tar(raw, **options)

    def denied(self, raw, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            self.inspect(raw, **changes)

    def test_exact_identity_relations_and_inert_script_names(self):
        raw = archive(tar_member('control', CONTROL),
                      tar_member('postinst', b'public placeholder, never executed\n', mode=0o755))
        result = self.inspect(raw)
        self.assertEqual((result.package, result.version, result.architecture), ('public-fixture', '1.0-1', 'amd64'))
        self.assertEqual(result.control_sha256, hashlib.sha256(CONTROL).hexdigest())
        self.assertEqual(result.maintainer_script_names, ('postinst',))
        self.assertFalse(hasattr(result, 'script_contents'))
        with self.assertRaises(FrozenInstanceError):
            result.package = 'other'

    def test_optional_root_and_dot_prefix(self):
        raw = archive(tar_member('./', b'', kind=b'5', mode=0o755), tar_member('./control', CONTROL))
        self.assertEqual(self.inspect(raw).member_names, ('.', 'control'))

    def test_identity_substitutions(self):
        for old, new in ((b'public-fixture', b'other-fixture'), (b'1.0-1', b'1.0-2'), (b'amd64', b'arm64')):
            self.denied(archive(tar_member('control', CONTROL.replace(old, new))))

    def test_relations_cannot_be_substituted_or_omitted(self):
        self.denied(archive(tar_member('control', CONTROL.replace(b'>= 1.0', b'>= 2.0'))))
        self.denied(archive(tar_member('control', CONTROL)), expected_relations=())

    def test_checksum_corruption(self):
        raw = bytearray(archive(tar_member('control', CONTROL)))
        raw[0] = ord('X')
        self.denied(bytes(raw))

    def test_traversal_and_nonflat_paths(self):
        for name in ('../control', '/control', '././control', 'sub/control', 'control '):
            self.denied(archive(tar_member(name, CONTROL)))
        self.denied(archive(tar_member('control', CONTROL, prefix='..')))

    def test_links_devices_sparse_and_extensions(self):
        for kind in (b'1', b'2', b'3', b'4', b'6', b'7', b'x', b'g', b'L', b'S'):
            self.denied(archive(tar_member('control', CONTROL, kind=kind)))

    def test_duplicate_canonical_names(self):
        self.denied(archive(tar_member('control', CONTROL), tar_member('./control', CONTROL)))

    def test_hidden_or_duplicate_control_identity(self):
        for control in (CONTROL + b'\nPackage: other\n', CONTROL + b'package: other\n',
                        CONTROL.replace(b'Package: public-fixture\n', b'Package: public-fixture\n injected\n')):
            self.denied(archive(tar_member('control', control)))

    def test_unsupported_header_formats(self):
        self.denied(archive(tar_member('control', CONTROL, magic=b'ustar ', version=b' \0')))
        self.denied(archive(tar_member('control', CONTROL, magic=b'\0' * 6)))

    def test_terminal_blocks_and_trailing_data(self):
        raw = archive(tar_member('control', CONTROL))
        self.denied(raw[:-512])
        self.denied(raw[:-1])
        self.denied(raw + b'X' * 512)

    def test_nonzero_padding_or_hidden_link_target(self):
        raw = bytearray(archive(tar_member('control', CONTROL)))
        raw[512 + len(CONTROL)] = 1
        self.denied(bytes(raw))
        self.denied(archive(tar_member('control', CONTROL, link='../other')))

    def test_privileged_modes_devices_and_binary_numbers(self):
        self.denied(archive(tar_member('control', CONTROL, mode=0o4644)))
        self.denied(archive(tar_member('control', CONTROL, device=1)))
        self.denied(archive(tar_member('control', CONTROL, size_field=b'\x80' + b'\0' * 11)))

    def test_control_member_and_total_bounds(self):
        raw = archive(tar_member('./', b'', kind=b'5'), tar_member('control', CONTROL))
        self.denied(raw, maximum_tar_bytes=len(raw) - 1)
        self.denied(raw, maximum_control_bytes=len(CONTROL) - 1)
        self.denied(raw, maximum_member_bytes=len(CONTROL) - 1)
        self.denied(raw, maximum_members=1)

    def test_unsupported_and_malformed_relation_expectations(self):
        raw = archive(tar_member('control', CONTROL))
        self.denied(raw, expected_relations=(('depends', 'public-support', '==', '1.0'),))
        self.denied(raw, expected_relations=RELATIONS + RELATIONS)
        self.denied(archive(tar_member('control', CONTROL.replace(b'public-support (>= 1.0)', b'public-support | other'))))

    def test_active_input_and_boolean_budgets(self):
        class Active(bytes):
            def __len__(self):
                raise AssertionError('hostile hook')
        self.denied(Active(archive(tar_member('control', CONTROL))))
        self.denied(archive(tar_member('control', CONTROL)), maximum_members=True)

    def test_missing_control_invalid_utf8_and_truncated_fields(self):
        self.denied(archive(tar_member('md5sums', b'public\n')))
        self.denied(archive(tar_member('control', CONTROL + b'\xff\n')))
        self.denied(archive(tar_member('control', CONTROL[:-1])))


if __name__ == '__main__':
    unittest.main()
