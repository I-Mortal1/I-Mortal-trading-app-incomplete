"""I_Mortal public initial-login transcript candidate.

The returned bytes are only a proof preimage. The protected issuer must
independently establish registry trust and currentness, verify possession,
consume the challenge durably, and recheck authorization before any effect.
"""
from .authentication_key_record import validate_authentication_key_record
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json


_DOMAIN = b'I-MORTAL:ACCOUNT-AUTHENTICATION:INITIAL-LOGIN:V1\n'
_SUBJECT = frozenset({'account_ref', 'device_ref', 'session_ref', 'grant_ref'})
_REFERENCES = frozenset({'challenge_ref', 'nonce', 'policy_digest', 'workload_digest'})
_REVISIONS = frozenset({'credential_revision', 'device_revision', 'registry_revision',
                       'authorization_epoch', 'authority_epoch', 'policy_revision', 'grant_revision'})
_FIELDS = _REFERENCES | _REVISIONS | {'protocol', 'audience', 'subject', 'issued_at', 'expires_at'}


def _positive(value):
    return type(value) is int and 1 <= value < 2**63


def _nonzero_ref(value):
    return hex_digest(value) != '0' * 64


def initial_login_proof_message(*, key_record, challenge, now):
    """Bind the exact public key record and challenge to immutable proof bytes."""
    try:
        record = validate_authentication_key_record(key_record)
        challenge = snapshot_public_json(challenge)
        if (type(challenge) is not dict or set(challenge) != _FIELDS
                or challenge['protocol'] != 'imortal-authentication-initial-login-challenge-v1'
                or challenge['audience'] != 'imortal-protected-registration-issuer'
                or not _positive(now)):
            raise ValueError()
        subject = challenge['subject']
        if (type(subject) is not dict or set(subject) != _SUBJECT
                or not all(_nonzero_ref(value) for value in subject.values())
                or not all(_nonzero_ref(challenge[name]) for name in _REFERENCES)
                or not all(_positive(challenge[name]) for name in _REVISIONS)
                or not all(_nonzero_ref(record[name]) for name in
                           ('registration_ref', 'key_fingerprint', 'original_anchor_fingerprint',
                            'immutable_key_version_ref', 'provenance_digest', 'enrollment_operation_ref'))):
            raise ValueError()
        issued = challenge['issued_at']
        expiry = challenge['expires_at']
        if (not _positive(issued) or not _positive(expiry)
                or not issued <= now < expiry or expiry - issued > 60
                or subject['account_ref'] != record['account_ref']
                or subject['device_ref'] != record['device_ref']
                or challenge['authority_epoch'] != record['authority_epoch']
                or challenge['policy_digest'] != record['policy_digest']):
            raise ValueError()
        return _DOMAIN + canonical({
            'challenge': challenge,
            'key_record_digest': digest(record),
        })
    except (CustodyDenied, ValueError, TypeError, KeyError):
        raise CustodyDenied('INITIAL_LOGIN_PROOF_BINDING_DENIED') from None
