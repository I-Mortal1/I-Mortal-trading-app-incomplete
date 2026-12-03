"""I_Mortal candidate replay descriptor for device membership intent."""

from dataclasses import dataclass
import hashlib

from membership_intent_binding import _bind_membership_proof


_NONCE_DOMAIN = b'I-MORTAL:ACCOUNT-DEVICE-MEMBERSHIP:NONCE:V1\x00'


@dataclass(frozen=True, slots=True)
class MembershipReservation:
    nonce_id: str
    transcript_sha256: str
    expires_at: int


def describe_membership_reservation(
    raw, *, expected_raw, subject, plan, key_record, expected_key_record, now,
):
    """Derive replay metadata from the same snapshot used for proof verification.

    A protected store must reserve and burn this descriptor independently.
    Constructing it neither consumes a nonce nor grants authorization.
    """
    intent, message = _bind_membership_proof(
        raw, expected_raw=expected_raw, subject=subject, plan=plan,
        key_record=key_record, expected_key_record=expected_key_record, now=now,
    )
    # Action, role, key and account changes must not yield a second replay slot.
    nonce_id = hashlib.sha256(_NONCE_DOMAIN + bytes.fromhex(intent['nonce'])).hexdigest()
    return MembershipReservation(nonce_id, hashlib.sha256(message).hexdigest(), intent['expiry'])
