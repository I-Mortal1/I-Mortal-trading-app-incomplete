"""Public P-256 verification for a candidate dual-approval release profile."""

from hashlib import sha256

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from imortal_custody.common import CustodyDenied, digest
from .pilot_release_intent import (
    _snapshot_pilot_release_intent,
    match_pilot_release_journal_binding,
    pilot_release_approval_message,
    pilot_release_journal_window,
)


def verify_pilot_release_signatures(task_digest, *, pinned_keys, signatures):
    """Verify two DER ECDSA signatures against separately enrolled DER SPKIs."""
    message = pilot_release_approval_message(task_digest)
    try:
        fingerprints = _pilot_release_signer_fingerprints(pinned_keys)
        if (type(signatures) is not tuple or len(signatures) != 2
                or any(type(raw) is not bytes or not 8 <= len(raw) <= 72 for raw in signatures)
                or signatures[0] == signatures[1]):
            raise ValueError()
        keys = tuple(serialization.load_der_public_key(raw) for raw in pinned_keys)
        for key, raw in zip(keys, pinned_keys):
            if (not isinstance(key, ec.EllipticCurvePublicKey)
                    or key.curve.name != 'secp256r1'
                    or key.public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo) != raw):
                raise ValueError()
        if keys[0].public_numbers() == keys[1].public_numbers():
            raise ValueError()
        for key, signature in zip(keys, signatures):
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return fingerprints
    except (ValueError, InvalidSignature, UnsupportedAlgorithm):
        raise CustodyDenied('PILOT_RELEASE_SIGNATURE_DENIED') from None


def _pilot_release_signer_fingerprints(pinned_keys):
    if (type(pinned_keys) is not tuple or len(pinned_keys) != 2
            or any(type(raw) is not bytes or not 1 <= len(raw) <= 128 for raw in pinned_keys)
            or pinned_keys[0] == pinned_keys[1]):
        raise CustodyDenied('PILOT_RELEASE_SIGNATURE_DENIED')
    return tuple(sha256(raw).hexdigest() for raw in pinned_keys)


def pilot_release_signer_roster_digest(pinned_keys):
    """Commit the Google HSM and I_Mortal approval keys in role order."""
    google_hsm, imortal_runtime = _pilot_release_signer_fingerprints(pinned_keys)
    return digest({
        'protocol': 'imortal-pilot-release-approval-roster-v1',
        'google_hsm_spki_sha256': google_hsm,
        'imortal_runtime_spki_sha256': imortal_runtime,
    })


def verify_pilot_release_journal_binding(
    value, *, approved_digest, approved_consent_digest, now_ms,
    authorization_deadline_ms, pinned_keys, signatures,
):
    """Return the task digest, slot, journal time and TTL after both signatures verify.

    The caller supplies trusted signer pins and independently established
    consent and current authorization deadline. This helper performs no writes.
    """
    snapshot = _snapshot_pilot_release_intent(value)
    task_digest, slot = match_pilot_release_journal_binding(
        snapshot, approved_digest=approved_digest,
        approved_consent_digest=approved_consent_digest, now_ms=now_ms,
        authorization_deadline_ms=authorization_deadline_ms,
    )
    journal_now, journal_ttl = pilot_release_journal_window(
        now_ms=now_ms, expires_at_ms=snapshot['expires_at_ms'],
    )
    if snapshot['participant_roster_digest'] != pilot_release_signer_roster_digest(pinned_keys):
        raise CustodyDenied('PILOT_RELEASE_SIGNATURE_DENIED')
    verify_pilot_release_signatures(task_digest, pinned_keys=pinned_keys, signatures=signatures)
    return task_digest, slot, journal_now, journal_ttl
