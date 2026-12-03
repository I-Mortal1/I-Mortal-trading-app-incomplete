import io
import os
import sys
import unittest
from unittest.mock import patch

if sys.platform == 'linux':
    import I_Mortal_linux_pipe_prepare as prepare


@unittest.skipUnless(sys.platform == 'linux', 'Linux descriptor handoff')
class PipeHandoffTests(unittest.TestCase):
    def setUp(self):
        self.streams = []
        for _ in range(2):
            reader, writer = os.pipe()
            self.addCleanup(os.close, writer)
            stream = io.FileIO(reader, 'rb')
            self.addCleanup(stream.close)
            self.streams.append(stream)
        self.controls = (100, 101, 102, 103)

    def test_conversation_requires_distinct_nonblocking_pipe_roles(self):
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, writer)
        request_reader = io.FileIO(reader, 'rb')
        self.addCleanup(request_reader.close)
        for stream in self.streams:
            os.set_blocking(stream.fileno(), False)
        with patch.object(prepare, 'prepare_frozen_pipe_owner') as transfer:
            self.assertIs(prepare.prepare_frozen_conversation_owner(
                *self.controls, writer, *self.streams), transfer.return_value)
            transfer.assert_called_once_with(*self.controls, *self.streams)
            transfer.reset_mock()
            with self.assertRaisesRegex(ValueError, '^I_Mortal_LINUX_PIPE_PREPARATION_DENIED$'):
                prepare.prepare_frozen_conversation_owner(
                    *self.controls, writer, request_reader, self.streams[1])
            transfer.assert_not_called()
            os.set_blocking(writer, True)
            with self.assertRaises(ValueError):
                prepare.prepare_frozen_conversation_owner(
                    *self.controls, writer, *self.streams)
            transfer.assert_not_called()

    def test_conversation_rechecks_writer_after_preparation(self):
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        for stream in self.streams:
            os.set_blocking(stream.fileno(), False)

        def drift(*args):
            os.set_blocking(writer, True)

        with patch.object(prepare, 'prepare_frozen_pipe_owner', side_effect=drift):
            with self.assertRaisesRegex(ValueError, '^I_Mortal_LINUX_PIPE_PREPARATION_DENIED$'):
                prepare.prepare_frozen_conversation_owner(
                    *self.controls, writer, *self.streams)
        for fd in (writer, *(stream.fileno() for stream in self.streams)):
            os.fstat(fd)

    def test_conversation_rejects_controls_before_inspecting_pipe_metadata(self):
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        controls = ((True, 101, 102, 103), (100, 100, 102, 103),
                    (writer, 101, 102, 103),
                    (self.streams[0].fileno(), 101, 102, 103))
        with (patch.object(prepare.os, 'fstat') as sample,
              patch.object(prepare, 'prepare_frozen_pipe_owner') as transfer):
            for control in controls:
                with self.subTest(control=control), self.assertRaises(ValueError):
                    prepare.prepare_frozen_conversation_owner(
                        *control, writer, *self.streams)
            sample.assert_not_called()
            transfer.assert_not_called()

    def test_same_descriptors_checked_before_and_after_owner_construction(self):
        readings = tuple(stream.fileno() for stream in self.streams)
        with (patch.object(prepare, 'validate_cgroup_transfer') as validate,
              patch.object(prepare, 'LinuxPipeOwner') as factory):
            factory.return_value.validate_pipes.return_value = True
            self.assertIs(prepare.prepare_frozen_pipe_owner(*self.controls, *self.streams),
                          factory.return_value)
            self.assertEqual([call.args for call in validate.call_args_list],
                             [(*self.controls, *readings)] * 2)
            factory.return_value.validate_pipes.assert_called_once_with(readings)

    def test_failed_recheck_leaves_both_pipes_open(self):
        with (patch.object(prepare, 'validate_cgroup_transfer',
                           side_effect=[None, ValueError('fixture drift')]),
              patch.object(prepare, 'LinuxPipeOwner')):
            with self.assertRaisesRegex(ValueError, '^I_Mortal_LINUX_PIPE_PREPARATION_DENIED$'):
                prepare.prepare_frozen_pipe_owner(*self.controls, *self.streams)
        for stream in self.streams:
            os.fstat(stream.fileno())

    def test_aliased_pipes_deny_before_factory_validation(self):
        with patch.object(prepare, 'validate_cgroup_transfer') as validate:
            with self.assertRaisesRegex(ValueError, '^I_Mortal_LINUX_PIPE_PREPARATION_DENIED$'):
                prepare.prepare_frozen_pipe_owner(*self.controls, self.streams[0], self.streams[0])
        validate.assert_not_called()

    def test_changed_control_identity_denies_even_when_both_validations_pass(self):
        first = tuple((1, fd) for fd in range(6))
        second = ((2, 0), *first[1:])
        with (patch.object(prepare, 'validate_cgroup_transfer', side_effect=[first, second]),
              patch.object(prepare, 'LinuxPipeOwner') as factory):
            with self.assertRaisesRegex(ValueError, '^I_Mortal_LINUX_PIPE_PREPARATION_DENIED$'):
                prepare.prepare_frozen_pipe_owner(*self.controls, *self.streams)
            factory.return_value.validate_pipes.assert_not_called()

    def test_distinct_descriptors_for_the_same_pipe_are_denied(self):
        with (io.FileIO(os.dup(self.streams[0].fileno()), 'rb') as alias,
              patch.object(prepare, 'validate_cgroup_transfer') as validate):
            self.assertNotEqual(self.streams[0].fileno(), alias.fileno())
            with self.assertRaisesRegex(ValueError, '^I_Mortal_LINUX_PIPE_PREPARATION_DENIED$'):
                prepare.prepare_frozen_pipe_owner(*self.controls, self.streams[0], alias)
            validate.assert_not_called()
            self.assertFalse(alias.closed)

    def test_replaced_pipe_at_same_descriptor_number_is_denied(self):
        replacement, writer = os.pipe()
        self.addCleanup(os.close, replacement)
        self.addCleanup(os.close, writer)
        reader = self.streams[0].fileno()

        def replace_pipe(*args, **kwargs):
            os.dup2(replacement, reader, inheritable=False)
            return unittest.mock.Mock()

        with (patch.object(prepare, 'validate_cgroup_transfer'),
              patch.object(prepare, 'LinuxPipeOwner', side_effect=replace_pipe)):
            with self.assertRaisesRegex(ValueError, '^I_Mortal_LINUX_PIPE_PREPARATION_DENIED$'):
                prepare.prepare_frozen_pipe_owner(*self.controls, *self.streams)
        self.assertEqual(os.fstat(reader).st_ino, os.fstat(replacement).st_ino)
