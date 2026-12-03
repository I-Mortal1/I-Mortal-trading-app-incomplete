"""Fail-closed membership proof admission candidate.

This composes proof binding, durable replay consumption, and the existing
native JIT/ZK acceptance gate. The current gate intentionally denies, so this
module cannot issue membership authority until that gate is independently
implemented and accepted.
"""

from imortal_custody.common import CustodyDenied
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from membership_proof_verification import verify_membership_actor_proof
from membership_replay import describe_membership_reservation


def attempt_membership_admission(
    *,
    raw, expected_raw, subject, plan, key_record, expected_key_record,
    enrolled_public_spki, signature, now, replay_journal, is_current,
):
    """Consume one proof attempt and return only a transcript digest on acceptance.

    An invalid proof or an unavailable JIT/ZK gate does not restore the nonce.
    The protected caller supplies an independent currentness check bound to its
    expected transcript. It must verify enrollment, authority epoch, revocation,
    and expiry. Any mutation still needs its own protected currentness check.
    This candidate returns no session or membership capability.
    """
    try:
        reservation = describe_membership_reservation(
            raw, expected_raw=expected_raw, subject=subject, plan=plan,
            key_record=key_record, expected_key_record=expected_key_record,
            now=now,
        )
        if is_current(reservation) is not True:
            raise ValueError()
        replay_journal.reserve(reservation)
    except Exception:
        raise CustodyDenied('MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN') from None

    proof_digest = None
    proof_error = None
    try:
        proof_digest = verify_membership_actor_proof(
            raw, expected_raw=expected_raw, subject=subject, plan=plan,
            key_record=key_record, expected_key_record=expected_key_record,
            enrolled_public_spki=enrolled_public_spki, signature=signature,
            now=now,
        )
    except Exception:
        proof_error = True

    try:
        replay_journal.burn(reservation)
    except Exception:
        raise CustodyDenied('MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN') from None

    if (proof_error is not None or type(proof_digest) is not str
            or proof_digest != reservation.transcript_sha256):
        raise CustodyDenied('MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN') from None
    try:
        if is_current(reservation) is not True:
            raise ValueError()
        require_accepted_treasury_jit_signing()
        if is_current(reservation) is not True:
            raise ValueError()
    except Exception:
        raise CustodyDenied('MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN') from None
    return proof_digest
