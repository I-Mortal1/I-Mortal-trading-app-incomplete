"""I_Mortal real public pipes/sealed memory with synthetic process status."""
from dataclasses import FrozenInstanceError
import hashlib
import unittest
from unittest.mock import patch

import repository_payload_handoff as handoff
from test_repository_verifier_real_pipes import PublicPipeOwner
from test_repository_verifier_status import VALID


class StatementHandoffTests(unittest.TestCase):
    def setUp(self):
        self.owner = PublicPipeOwner()
        self.addCleanup(self.cleanup)

    def cleanup(self):
        self.assertTrue(self.owner.close_all())
        self.assertFalse(self.owner.owned)

    def seed(self, status=VALID):
        self.assertLessEqual(len(status), 1024)
        for channel, raw in enumerate((b'Q', status, b'E')):
            for offset in range(0, len(raw), 2):
                self.owner.write(channel, raw[offset:offset + 2])
            self.owner.close_writer(channel)

    def call(self):
        return handoff.collect_untrusted_statement(
            self.owner, tuple(self.owner.readers), timeout=0.1,
            payload_limit=2, status_limit=1024, error_limit=2, aggregate_limit=1028)

    def denied(self):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_PAYLOAD_HANDOFF_DENIED$'):
            self.call()
        self.assertEqual(self.owner.cleanup_calls, 1)
        self.assertFalse(self.owner.owned)

    def test_exact_payload_and_statement_are_untrusted(self):
        self.seed()
        result = self.call()
        self.assertEqual(result.payload, b'Q')
        self.assertEqual(result.payload_sha256, hashlib.sha256(b'Q').hexdigest())
        self.assertEqual(result.signature_statement.transcript_sha256, hashlib.sha256(VALID).hexdigest())
        self.assertEqual((result.stderr_bytes, result.stderr_sha256), (1, hashlib.sha256(b'E').hexdigest()))
        self.assertFalse(hasattr(result, 'verified'))
        self.assertFalse(hasattr(result, 'accepted'))
        with self.assertRaises(FrozenInstanceError):
            result.payload = b'X'

    def test_revocation_status_denied(self):
        self.seed(VALID + b'[GNUPG:] REVKEYSIG public\n')
        self.denied()

    def test_failed_child_never_decodes(self):
        self.seed()
        self.owner.status = 1
        with patch.object(handoff, 'decode_untrusted_signature_statement') as decode:
            self.denied()
            decode.assert_not_called()

    def test_cleanup_uncertainty_never_decodes(self):
        self.seed()
        real = self.owner.retire_and_reap
        def uncertain(deadline):
            real(deadline)
            return False
        self.owner.retire_and_reap = uncertain
        with patch.object(handoff, 'decode_untrusted_signature_statement') as decode:
            self.denied()
            decode.assert_not_called()

    def test_decode_only_after_owned_cleanup(self):
        self.seed()
        real = handoff.decode_untrusted_signature_statement
        def checked(raw):
            self.assertEqual(self.owner.cleanup_calls, 1)
            self.assertFalse(self.owner.owned)
            return real(raw)
        with patch.object(handoff, 'decode_untrusted_signature_statement', side_effect=checked) as decode:
            self.call()
            decode.assert_called_once_with(VALID)

    def test_truncated_status_denied(self):
        self.seed(VALID[:-1])
        self.denied()


if __name__ == '__main__':
    unittest.main()
