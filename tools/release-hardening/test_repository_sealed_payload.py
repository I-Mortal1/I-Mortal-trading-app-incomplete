"""I_Mortal Linux public-memory fixtures; no children, signatures or keys."""
import errno
import fcntl
import os
import unittest
from unittest.mock import patch

import repository_sealed_payload as sealed


class SealedPayloadTests(unittest.TestCase):
    def test_roundtrip_and_noninheritance(self):
        with sealed.owned_sealed_payload(b'public QP') as fd:
            self.assertEqual(sealed.read_sealed_payload(fd), b'public QP')
            self.assertFalse(os.get_inheritable(fd))
            required = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
                        | fcntl.F_SEAL_SEAL | sealed.F_SEAL_EXEC)
            self.assertEqual(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required, required)

    def test_write_resize_execute_denials(self):
        with sealed.owned_sealed_payload(b'QP') as fd:
            for effect in (lambda: os.pwrite(fd, b'X', 0),
                           lambda: os.ftruncate(fd, 1),
                           lambda: os.ftruncate(fd, 3),
                           lambda: os.fchmod(fd, 0o500)):
                with self.assertRaises(OSError):
                    effect()
            self.assertEqual(sealed.read_sealed_payload(fd), b'QP')

    def test_descriptor_closed_after_context(self):
        with sealed.owned_sealed_payload(b'Q') as fd:
            retained = fd
        with self.assertRaises(OSError) as error:
            os.fstat(retained)
        self.assertEqual(error.exception.errno, errno.EBADF)

    def test_invalid_payload_before_allocation(self):
        class Active(bytes):
            def __len__(self):
                raise AssertionError('hook called')
        for payload in (b'', bytearray(b'Q'), Active(b'Q'), b'Q' * (sealed.MAX_PAYLOAD_BYTES + 1)):
            with patch.object(sealed.os, 'memfd_create') as create:
                with self.assertRaises(ValueError):
                    with sealed.owned_sealed_payload(payload):
                        self.fail('invalid input yielded')
                create.assert_not_called()

    def test_unsupported_noexec_denies_without_retry(self):
        with patch.object(sealed.os, 'memfd_create', side_effect=OSError(errno.EINVAL, 'fixture')) as create:
            with self.assertRaises(OSError):
                with sealed.owned_sealed_payload(b'Q'):
                    self.fail('unsupported allocation yielded')
            create.assert_called_once()
            self.assertTrue(create.call_args.args[1] & sealed.MFD_NOEXEC_SEAL)

    def test_partial_writes(self):
        write = os.pwrite
        with patch.object(sealed.os, 'pwrite', side_effect=lambda fd, data, offset: write(fd, data[:1], offset)):
            with sealed.owned_sealed_payload(b'public QP') as fd:
                self.assertEqual(sealed.read_sealed_payload(fd), b'public QP')

    def test_short_read_denied(self):
        with sealed.owned_sealed_payload(b'Q') as fd:
            with patch.object(sealed.os, 'pread', return_value=b''):
                with self.assertRaises(ValueError):
                    sealed.read_sealed_payload(fd)

    def test_inheritable_descriptor_denied(self):
        with sealed.owned_sealed_payload(b'Q') as fd:
            os.set_inheritable(fd, True)
            try:
                with self.assertRaises(ValueError):
                    sealed.read_sealed_payload(fd)
            finally:
                os.set_inheritable(fd, False)

    def test_unsealed_storage_denied(self):
        fd = os.memfd_create('I_Mortal-public-unsealed-fixture',
                             os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | sealed.MFD_NOEXEC_SEAL)
        try:
            os.pwrite(fd, b'Q', 0)
            os.fchmod(fd, 0o400)
            with self.assertRaises(ValueError):
                sealed.read_sealed_payload(fd)
        finally:
            os.close(fd)

    def test_failed_copy_closes_owned_descriptor(self):
        create = os.memfd_create
        allocated = []
        def tracked_create(*args):
            fd = create(*args)
            allocated.append(fd)
            return fd
        with patch.object(sealed.os, 'memfd_create', side_effect=tracked_create), \
             patch.object(sealed.os, 'pwrite', return_value=0):
            with self.assertRaises(ValueError):
                with sealed.owned_sealed_payload(b'Q'):
                    self.fail('failed write yielded')
        self.assertEqual(len(allocated), 1)
        with self.assertRaises(OSError):
            os.fstat(allocated[0])


if __name__ == '__main__':
    unittest.main()
