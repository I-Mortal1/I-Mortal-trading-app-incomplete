"""Reject placeholder zero digests at the unselected public binding boundary."""
import json
import unittest

from I_Mortal_signing_participant_binding import decode_public_binding


class ParticipantBindingZeroDigestTests(unittest.TestCase):
    def setUp(self):
        self.statement = {
            "version": 1,
            "route": "manual-action",
            "account_digest": "1" * 64,
            "agent_digest": "2" * 64,
            "device_enrollment_digest": "3" * 64,
            "session_digest": "4" * 64,
            "action_digest": "5" * 64,
            "grant_digest": "6" * 64,
            "participant_a_enrollment_digest": "7" * 64,
            "participant_b_enrollment_digest": "8" * 64,
            "chain_scope_digest": "9" * 64,
            "limits_digest": "a" * 64,
            "nonce_digest": "b" * 64,
            "policy_epoch": 1,
            "revocation_epoch": 1,
            "issued_at_ms": 1000,
            "expires_at_ms": 61000,
            "participant_a_role": "device",
            "participant_b_role": "independent-hsm",
            "quorum": "2-of-2",
        }

    def _decode(self, statement):
        return decode_public_binding(
            json.dumps(statement, separators=(",", ":")).encode("ascii"),
            2000,
        )

    def test_nonzero_digest_values_are_accepted_as_public_data(self):
        decoded = self._decode(self.statement)
        self.assertEqual(decoded["account_digest"], "1" * 64)

    def test_every_digest_field_rejects_all_zero_placeholder(self):
        fields = (
            "account_digest", "agent_digest", "device_enrollment_digest",
            "session_digest", "action_digest", "grant_digest",
            "participant_a_enrollment_digest", "participant_b_enrollment_digest",
            "chain_scope_digest", "limits_digest", "nonce_digest",
        )
        for field in fields:
            with self.subTest(field=field):
                candidate = dict(self.statement)
                candidate[field] = "0" * 64
                with self.assertRaisesRegex(ValueError, "^SIGNING_PARTICIPANT_BINDING_REJECTED$"):
                    self._decode(candidate)


if __name__ == "__main__":
    unittest.main(verbosity=2)
