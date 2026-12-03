"""I_Mortal real public pipes/storage; synthetic process owner only."""
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
import unittest
from unittest.mock import patch

import repository_payload_handoff as handoff
from test_repository_verifier_real_pipes import PublicPipeOwner


class PayloadHandoffTests(unittest.TestCase):
    def setUp(self):
        self.owner = PublicPipeOwner()
        self.addCleanup(self.cleanup)
        for channel, value in enumerate((b'Q', b'P', b'E')):
            self.owner.write(channel, value)
            self.owner.close_writer(channel)

    def cleanup(self):
        self.assertTrue(self.owner.close_all())
        self.assertFalse(self.owner.owned)

    def collect(self, **changes):
        options = dict(timeout=0.1, payload_limit=2, status_limit=2,
                       error_limit=2, aggregate_limit=6)
        options.update(changes)
        return handoff.collect_unverified_payload(self.owner, tuple(self.owner.readers), **options)

    def denied(self, **changes):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PAYLOAD_HANDOFF_DENIED$'):
            self.collect(**changes)
        self.assertEqual(self.owner.cleanup_calls, 1)
        self.assertFalse(self.owner.owned)

    def test_exact_unverified_output_after_cleanup(self):
        result = self.collect()
        self.assertEqual((result.payload, result.machine_status, result.stderr), (b'Q', b'P', b'E'))
        self.assertEqual(self.owner.cleanup_calls, 1)
        self.assertFalse(self.owner.owned)
        self.assertFalse(hasattr(result, 'verified'))
        with self.assertRaises(FrozenInstanceError):
            result.payload = b'X'

    def test_child_failure_never_finalizes(self):
        self.owner.status = 1
        with patch.object(handoff, 'owned_sealed_payload') as allocate:
            self.denied()
            allocate.assert_not_called()

    def test_overflow_never_finalizes(self):
        with patch.object(handoff, 'owned_sealed_payload') as allocate:
            self.denied(aggregate_limit=2)
            allocate.assert_not_called()

    def test_storage_failure_after_pipe_cleanup(self):
        with patch.object(handoff, 'owned_sealed_payload', side_effect=OSError('public fixture')):
            self.denied()

    def test_snapshot_substitution_denied(self):
        with patch.object(handoff, 'read_sealed_payload', return_value=b'X'):
            self.denied()

    def test_storage_close_uncertainty_denied(self):
        real = handoff.owned_sealed_payload
        @contextmanager
        def close_uncertain(payload):
            with real(payload) as fd:
                yield fd
            # Actual storage is closed; simulate a lost cleanup acknowledgement.
            raise OSError('public fixture close uncertainty')
        with patch.object(handoff, 'owned_sealed_payload', close_uncertain):
            self.denied()


if __name__ == '__main__':
    unittest.main()
