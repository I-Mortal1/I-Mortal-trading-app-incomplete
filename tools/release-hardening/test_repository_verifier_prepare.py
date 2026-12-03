"""I_Mortal preparation orchestration doubles only; no real FileIO/OS effects."""
from contextlib import ExitStack
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    'I_Mortal_public_verifier_prepare', Path(__file__).with_name('I_Mortal_linux_verifier_prepare.py'))
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)


class RawFixture:
    def __init__(self, fd):
        self.fd = fd
        self.close = Mock(side_effect=AssertionError('factory handle closed'))

    def fileno(self):
        return self.fd


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.streams = tuple(RawFixture(fd) for fd in (12, 13, 14))
        self.order = []
        self.owner = SimpleNamespace(validate_pipes=Mock(side_effect=self.owner_check))
        self.validate = self.stack.enter_context(patch.object(
            prepare, 'validate_verifier_cgroup_transfer', side_effect=self.transfer_check))
        self.construct = self.stack.enter_context(patch.object(
            prepare, 'LinuxVerifierPipeOwner', side_effect=self.construct_owner))
        self.stack.enter_context(patch.object(prepare.io, 'FileIO', RawFixture))

    def transfer_check(self, *fds):
        self.assertEqual(fds, (10, 11, 15, 16, 12, 13, 14))
        self.order.append('transfer')

    def construct_owner(self, *args, **kwargs):
        self.order.append('construct')
        self.assertEqual(args, (10, 11, *self.streams))
        self.assertEqual(kwargs, {'events_fd': 15, 'kill_fd': 16})
        return self.owner

    def owner_check(self, fds):
        self.order.append('owner')
        self.assertEqual(fds, (12, 13, 14))
        return True

    def call(self, streams=None, directory=10):
        return prepare.prepare_frozen_verifier_owner(
            directory, 11, 15, 16, *(self.streams if streams is None else streams))

    def denied(self, **kwargs):
        with self.assertRaisesRegex(ValueError, '^I_Mortal_VERIFIER_PREPARATION_DENIED$'):
            self.call(**kwargs)
        for stream in self.streams:
            stream.close.assert_not_called()

    def test_valid_order_and_exact_return(self):
        self.assertIs(self.call(), self.owner)
        self.assertEqual(self.order, ['transfer', 'construct', 'transfer', 'owner'])

    def test_active_stream_rejected_before_callbacks(self):
        class Active(RawFixture):
            def fileno(self):
                raise AssertionError('hostile hook')
        self.denied(streams=(Active(12), self.streams[1], self.streams[2]))
        self.validate.assert_not_called()
        self.construct.assert_not_called()

    def test_duplicate_and_boolean_descriptors(self):
        self.streams[2].fd = 13
        self.denied()
        self.denied(directory=True)
        self.validate.assert_not_called()

    def test_first_validation_failure(self):
        self.validate.side_effect = ValueError('public fixture')
        self.denied()
        self.construct.assert_not_called()

    def test_constructor_failure(self):
        self.construct.side_effect = ValueError('public fixture')
        self.denied()
        self.validate.assert_called_once()

    def test_second_validation_failure(self):
        self.validate.side_effect = [None, ValueError('public fixture')]
        self.denied()
        self.assertEqual(self.validate.call_count, 2)
        self.owner.validate_pipes.assert_not_called()

    def test_final_owner_denial(self):
        self.owner.validate_pipes.side_effect = None
        self.owner.validate_pipes.return_value = False
        self.denied()

    def test_stream_drift_during_construction(self):
        def drift(*args, **kwargs):
            self.streams[2].fd = 99
            return self.owner
        self.construct.side_effect = drift
        self.denied()
        self.validate.assert_called_once()

    def test_nonboolean_owner_acknowledgement(self):
        self.owner.validate_pipes.side_effect = None
        self.owner.validate_pipes.return_value = 1
        self.denied()


if __name__ == '__main__':
    unittest.main()
