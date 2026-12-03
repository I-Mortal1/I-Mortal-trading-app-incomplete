"""I_Mortal candidate public verification for initial-login possession.

The caller supplies the independently resolved enrollment record and its own
outstanding challenge. This layer only checks the signature and the binding.
The protected issuer still owns currentness, replay prevention, and admission.
"""
from dataclasses import dataclass
import hashlib

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from .authentication_key_record import bind_authentication_key_record
from .authentication_login_binding import initial_login_proof_message
from .authentication_snapshot_signatures import _public, _signature, _verify
from .common import CustodyDenied


@dataclass(frozen=True, slots=True)
class CheckedInitialLoginProof:
    transcript_sha256: str
    authentication_key_fingerprint: str


def check_initial_login_proof(*, key_record, expected_record, outstanding_challenge,
                              public_key_spki, signature, now):
    """Check a canonical P256 proof for the exact outstanding login challenge."""
    try:
        if (type(public_key_spki) is not bytes or len(public_key_spki) != 91
                or type(signature) is not bytes or len(signature) != 64):
            raise ValueError()
        record = bind_authentication_key_record(key_record, expected_record=expected_record)
        fingerprint = hashlib.sha256(public_key_spki).hexdigest()
        if fingerprint != record['key_fingerprint']:
            raise ValueError()
        transcript = initial_login_proof_message(
            key_record=record, challenge=outstanding_challenge, now=now,
        )
        public_key = _public(public_key_spki)
        _verify(public_key, _signature(signature.hex()), transcript)
        return CheckedInitialLoginProof(hashlib.sha256(transcript).hexdigest(), fingerprint)
    except (CustodyDenied, InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        raise CustodyDenied('INITIAL_LOGIN_POSSESSION_DENIED') from None
