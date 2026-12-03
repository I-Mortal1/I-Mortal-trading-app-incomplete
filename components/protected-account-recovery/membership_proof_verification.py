"""I_Mortal candidate actor proof verifier for protected composition only."""

import hashlib

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from imortal_custody.authentication_snapshot_signatures import _public, _signature, _verify
from imortal_custody.common import CustodyDenied, snapshot_public_json
from membership_intent_binding import membership_proof_message


def verify_membership_actor_proof(
    raw, *, expected_raw, subject, plan, key_record, expected_key_record,
    enrolled_public_spki, signature, now,
):
    """Verify a P-256 proof using the protected caller's enrolled public key.

    Returns a transcript digest. Currentness, independent enrollment, JIT/ZK
    verification, target proof, and replay consumption belong to the caller.
    """
    try:
        if (type(enrolled_public_spki) is not bytes or len(enrolled_public_spki) != 91
                or type(signature) is not bytes or len(signature) != 64):
            raise ValueError()
        key, reference = snapshot_public_json([key_record, expected_key_record])
        message = membership_proof_message(
            raw, expected_raw=expected_raw, subject=subject, plan=plan,
            key_record=key, expected_key_record=reference, now=now,
        )
        if hashlib.sha256(enrolled_public_spki).hexdigest() != key['key_fingerprint']:
            raise ValueError()
        _verify(_public(enrolled_public_spki), _signature(signature.hex()), message)
        return hashlib.sha256(message).hexdigest()
    except (CustodyDenied, InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        raise CustodyDenied('MEMBERSHIP_ACTOR_PROOF_DENIED') from None
