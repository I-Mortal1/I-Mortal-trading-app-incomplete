"""I_Mortal synthetic ar envelopes only; opaque bodies, no extraction/codecs."""
from dataclasses import FrozenInstanceError
import hashlib
import unittest
from unittest.mock import patch

import repository_packages as packages


def member(name, body, *, slash=True, timestamp='0', uid='0', gid='0', mode='100644', size=None):
    fields = [(name + ('/' if slash else ''), 16), (timestamp, 12), (uid, 6), (gid, 6),
              (mode, 8), (str(len(body)) if size is None else size, 10)]
    header = b''
    for value, width in fields:
        raw = value.encode('ascii')
        assert len(raw) <= width
        header += raw.ljust(width, b' ')
    return header + b'`\n' + body + (b'\n' if len(body) % 2 else b'')


def envelope(control='control.tar.xz', data='data.tar.xz', slash=True):
    return (b'!<arch>\n' + member('debian-binary', b'2.0\n', slash=slash)
            + member(control, b'public-control', slash=slash)
            + member(data, b'public-data', slash=slash))


class DebEnvelopeTests(unittest.TestCase):
    def inspect(self, raw, **changes):
        options = dict(expected_bytes=len(raw), expected_sha256=hashlib.sha256(raw).hexdigest(),
                       maximum_archive_bytes=8192, maximum_control_bytes=1024, maximum_data_bytes=1024)
        options.update(changes)
        return packages.inspect_public_deb_envelope(raw, **options)

    def denied(self, raw, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PACKAGES_DENIED$'):
            self.inspect(raw, **changes)

    def test_exact_offsets_hashes_and_immutability(self):
        raw = envelope()
        result = self.inspect(raw)
        for item, expected in ((result.control, b'public-control'), (result.data, b'public-data')):
            self.assertEqual(raw[item.offset:item.offset + item.member_bytes], expected)
            self.assertEqual(item.member_sha256, hashlib.sha256(expected).hexdigest())
        self.assertFalse(hasattr(result, 'accepted'))
        with self.assertRaises(FrozenInstanceError):
            result.control.offset = 0

    def test_opaque_compression_labels_never_activate_codec(self):
        with patch.object(packages, 'decompress_public_index_xz') as decode:
            for suffix in ('', '.gz', '.xz', '.zst'):
                for other in ('', '.gz', '.xz', '.zst'):
                    self.inspect(envelope('control.tar' + suffix, 'data.tar' + other))
            decode.assert_not_called()

    def test_optional_trailing_name_slash(self):
        self.assertEqual(self.inspect(envelope(slash=False)).data.name, 'data.tar.xz')

    def test_outer_hash_and_size_substitution(self):
        raw = envelope()
        self.denied(raw, expected_sha256='0' * 64)
        self.denied(raw, expected_bytes=len(raw) + 1)

    def test_bad_magic(self):
        self.denied(b'BADMAGIC' + envelope()[8:])

    def test_wrong_member_order(self):
        self.denied(b'!<arch>\n' + member('debian-binary', b'2.0\n')
                    + member('data.tar.xz', b'Q') + member('control.tar.xz', b'P'))

    def test_duplicate_required_member(self):
        self.denied(b'!<arch>\n' + member('debian-binary', b'2.0\n')
                    + member('control.tar.xz', b'Q') + member('control.tar.xz', b'P'))

    def test_missing_required_members(self):
        for raw in (b'!<arch>\n', b'!<arch>\n' + member('debian-binary', b'2.0\n'),
                    b'!<arch>\n' + member('debian-binary', b'2.0\n') + member('control.tar.xz', b'Q')):
            self.denied(raw)

    def test_extra_members_denied_by_narrow_profile(self):
        self.denied(envelope() + member('_public', b'Q'))
        self.denied(b'!<arch>\n' + member('debian-binary', b'2.0\n') + member('_public', b'Q')
                    + member('control.tar.xz', b'P') + member('data.tar.xz', b'E'))

    def test_unsupported_format_version(self):
        for value in (b'1.0\n', b'2.1\n', b'2.0\nextra\n'):
            self.denied(b'!<arch>\n' + member('debian-binary', value)
                        + member('control.tar.xz', b'Q') + member('data.tar.xz', b'P'))

    def test_invalid_header_trailer(self):
        raw = bytearray(envelope())
        raw[8 + 58:8 + 60] = b'XX'
        self.denied(bytes(raw))

    def test_invalid_numeric_fields(self):
        for change in ({'timestamp': '-1'}, {'uid': '+1'}, {'gid': 'x'}, {'mode': '888'}, {'size': '-1'}):
            self.denied(b'!<arch>\n' + member('debian-binary', b'2.0\n', **change)
                        + member('control.tar.xz', b'Q') + member('data.tar.xz', b'P'))

    def test_explicit_member_caps(self):
        raw = envelope()
        self.denied(raw, maximum_control_bytes=2)
        self.denied(raw, maximum_data_bytes=2)
        self.denied(raw, maximum_archive_bytes=len(raw) - 1)

    def test_padding_and_truncation(self):
        raw = envelope()
        self.denied(raw[:-1])
        self.denied(raw[:-1] + b'X')
        self.denied(raw[:8 + 59])
        self.denied(raw[:-4])

    def test_longname_and_unsupported_labels(self):
        for name in ('#1/12', '//', 'control.tar.bz2'):
            self.denied(b'!<arch>\n' + member('debian-binary', b'2.0\n')
                        + member(name, b'Q', slash=False) + member('data.tar.xz', b'P'))

    def test_active_inputs_and_boolean_budgets(self):
        class Active(bytes):
            def __len__(self):
                raise AssertionError('hostile hook')
        with self.assertRaises(ValueError):
            packages.inspect_public_deb_envelope(Active(envelope()), expected_bytes=len(envelope()),
                expected_sha256=hashlib.sha256(envelope()).hexdigest(), maximum_archive_bytes=8192,
                maximum_control_bytes=1024, maximum_data_bytes=1024)
        self.denied(envelope(), maximum_control_bytes=True)
        self.denied(envelope(), maximum_data_bytes=False)


if __name__ == '__main__':
    unittest.main()
