"""I_Mortal actual Python class composition; all kernel observations doubled."""
import unittest
from unittest.mock import patch

import I_Mortal_linux_verifier_prepare as prepare
from I_Mortal_linux_verifier_owner import LinuxVerifierPipeOwner
from test_repository_verifier_transfer import TransferTests


class RawFixture:
    def __init__(self, fd):
        self.fd = fd

    def fileno(self):
        return self.fd

    def close(self):
        raise AssertionError('factory stream unexpectedly closed')


class ActualClassTests(unittest.TestCase):
    def setUp(self):
        # Reuse the existing explicit kernel-observation doubles, not its tests.
        self.fixture = TransferTests('test_exact_seven_descriptors')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.streams = tuple(RawFixture(fd) for fd in (12, 13, 14))
        self.type_patch = patch.object(prepare.io, 'FileIO', RawFixture)
        self.type_patch.start()
        self.addCleanup(self.type_patch.stop)

    def call(self):
        return prepare.prepare_frozen_verifier_owner(10, 11, 15, 16, *self.streams)

    def denied(self):
        with self.assertRaisesRegex(ValueError, '^I_Mortal_VERIFIER_PREPARATION_DENIED$'):
            self.call()

    def test_actual_validator_and_owner(self):
        real = prepare.validate_verifier_cgroup_transfer
        with patch.object(prepare, 'validate_verifier_cgroup_transfer', wraps=real) as validate:
            owner = self.call()
        self.assertIs(type(owner), LinuxVerifierPipeOwner)
        self.assertEqual(validate.call_count, 2)
        self.assertTrue(owner.validate_pipes((12, 13, 14)))
        self.assertIsNone(owner.poll())

    def test_actual_transfer_pipe_alias_denial(self):
        self.fixture.info[14].st_ino = 12
        self.denied()
        self.fixture.library.assert_not_called()

    def test_actual_second_validation_trust_drift(self):
        real = prepare.validate_verifier_cgroup_transfer
        calls = []
        def changed(*args):
            calls.append(args)
            if len(calls) == 2:
                self.fixture.fs_kind = 0x01021994
            return real(*args)
        with patch.object(prepare, 'validate_verifier_cgroup_transfer', side_effect=changed):
            self.denied()
        self.assertEqual(len(calls), 2)

    def test_actual_owner_direct_child_wait_denial(self):
        # First wait belongs to transfer validation; second to owner construction.
        with patch.object(prepare.LinuxVerifierPipeOwner.__init__.__globals__['os'],
                          'waitid', side_effect=[None, OSError('public nonchild fixture')]):
            self.denied()

    def test_actual_owner_control_drift_after_preparation(self):
        owner = self.call()
        self.fixture.info[16].st_ino = 999
        self.assertFalse(owner.validate_pipes((12, 13, 14)))
        self.fixture.info[16].st_ino = 16
        self.assertFalse(owner.validate_pipes((12, 13, 14)))

    def test_actual_owner_stream_drift_during_construction(self):
        real = LinuxVerifierPipeOwner.__init__
        def changed(owner, *args, **kwargs):
            real(owner, *args, **kwargs)
            self.streams[2].fd = 99
        with patch.object(LinuxVerifierPipeOwner, '__init__', changed):
            self.denied()


if __name__ == '__main__':
    unittest.main()
