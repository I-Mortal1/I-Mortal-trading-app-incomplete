"""I_Mortal public reservation descriptor for an initial-login challenge.

The protected issuer supplies the exact outstanding challenge and trusted time.
This module has no storage port and cannot reserve, consume, or admit a login.
"""
from dataclasses import dataclass
import hashlib
import json

from .authentication_login_binding import initial_login_proof_message


_NONCE_DOMAIN = b'I-MORTAL:ACCOUNT-AUTHENTICATION:INITIAL-LOGIN-NONCE:V1\x00'


@dataclass(frozen=True, slots=True)
class InitialLoginReservation:
    nonce_id: str
    transcript_sha256: str
    expires_at: int


def describe_initial_login_reservation(*, key_record, outstanding_challenge, now):
    """Derive the replay key and exact transcript digest for a trusted store."""
    transcript = initial_login_proof_message(
        key_record=key_record, challenge=outstanding_challenge, now=now,
    )
    # Read the validated snapshot from the transcript rather than reading
    # caller-owned challenge data again after the digest is determined.
    bound = json.loads(transcript.split(b'\n', 1)[1])['challenge']
    # One nonce maps to one replay key across session, policy and key changes.
    nonce_id = hashlib.sha256(_NONCE_DOMAIN + bytes.fromhex(bound['nonce'])).hexdigest()
    return InitialLoginReservation(nonce_id, hashlib.sha256(transcript).hexdigest(),
                                   bound['expires_at'])
