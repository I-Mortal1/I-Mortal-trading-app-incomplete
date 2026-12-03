"""Public verification for a proposed I_Mortal login currentness receipt.

An accepted issuer must source the registry and trust pins independently, own
the request nonce, and perform fresh revalidation at the session effect boundary.
This module reads no registry, policy, signing key or session store.
"""
from dataclasses import dataclass
import hashlib

from .authentication_key_record import validate_authentication_key_record
from .authentication_login_binding import initial_login_proof_message
from .authentication_snapshot_signatures import _public, _signature, _verify
from .common import CustodyDenied, canonical, hex_digest, snapshot_public_json, strict_json


_REQUEST = 'imortal-initial-login-currentness-request-v1'
_RECEIPT = 'imortal-initial-login-currentness-receipt-v1'
_AUDIENCE = 'imortal-protected-registration-issuer'
_REGISTRY_DOMAIN = b'I-MORTAL:INITIAL-LOGIN-CURRENTNESS:REGISTRY:V1\n'
_TRUST_DOMAIN = b'I-MORTAL:INITIAL-LOGIN-CURRENTNESS:TRUST:V1\n'
_STATEMENT = frozenset({'protocol', 'audience', 'request_sha256', 'status', 'issued_at', 'expires_at'})
_MAXIMUM_AGE = 5
_MAXIMUM_LIFETIME = 15


@dataclass(frozen=True, slots=True)
class CheckedInitialLoginCurrentness:
    request_sha256: str
    transcript_sha256: str
    expires_at: int


def _time(value):
    if type(value) is not int or not 1 <= value < 2**63:
        raise ValueError()
    return value


def initial_login_currentness_request(*, key_record, outstanding_challenge, request_nonce, now):
    """Build the exact public request for one issuer-owned revalidation nonce."""
    try:
        record = validate_authentication_key_record(key_record)
        challenge = snapshot_public_json(outstanding_challenge)
        transcript = initial_login_proof_message(key_record=record, challenge=challenge, now=_time(now))
        if type(request_nonce) is not str or hex_digest(request_nonce) in ('0' * 64, challenge['nonce']):
            raise ValueError()
        return canonical({'protocol': _REQUEST, 'audience': _AUDIENCE, 'nonce': request_nonce,
                          'transcript_sha256': hashlib.sha256(transcript).hexdigest()})
    except Exception:
        raise CustodyDenied('INITIAL_LOGIN_CURRENTNESS_REQUEST_DENIED') from None


def check_initial_login_currentness(*, key_record, outstanding_challenge, request_nonce,
                                   receipt_wire, registry_spki, trust_spki, trusted_clock):
    """Check two independent public signatures over the exact currentness reply."""
    try:
        if (type(receipt_wire) is not bytes or not 1 <= len(receipt_wire) <= 2048
                or any(type(key) is not bytes or len(key) != 91 for key in (registry_spki, trust_spki))
                or registry_spki == trust_spki or not callable(trusted_clock)):
            raise ValueError()
        record = validate_authentication_key_record(key_record)
        challenge = snapshot_public_json(outstanding_challenge)
        before = _time(trusted_clock())
        request = initial_login_currentness_request(key_record=record, outstanding_challenge=challenge,
                                                    request_nonce=request_nonce, now=before)
        request_sha256 = hashlib.sha256(request).hexdigest()
        receipt = strict_json(receipt_wire.decode('utf-8', 'strict'))
        if (type(receipt) is not dict or set(receipt) != _STATEMENT | {'registry_signature', 'trust_signature'}
                or canonical(receipt) != receipt_wire or receipt['protocol'] != _RECEIPT
                or receipt['audience'] != _AUDIENCE or receipt['request_sha256'] != request_sha256
                or receipt['status'] != 'current'):
            raise ValueError()
        issued, expires = _time(receipt['issued_at']), _time(receipt['expires_at'])
        if (not challenge['issued_at'] <= issued <= before < expires <= challenge['expires_at']
                or before - issued > _MAXIMUM_AGE or expires - issued > _MAXIMUM_LIFETIME):
            raise ValueError()
        device_roles = {record['key_fingerprint'], record['original_anchor_fingerprint'],
                        *record['other_role_fingerprints']}
        if any(hashlib.sha256(key).hexdigest() in device_roles for key in (registry_spki, trust_spki)):
            raise ValueError()
        statement = canonical({name: receipt[name] for name in _STATEMENT})
        registry, trust = _public(registry_spki), _public(trust_spki)
        registry_sig, trust_sig = (_signature(receipt[name]) for name in ('registry_signature', 'trust_signature'))
        _verify(registry, registry_sig, _REGISTRY_DOMAIN + statement)
        _verify(trust, trust_sig, _TRUST_DOMAIN + statement)
        after = _time(trusted_clock())
        if not before <= after < expires or after - issued > _MAXIMUM_AGE:
            raise ValueError()
        return CheckedInitialLoginCurrentness(request_sha256, strict_json(request.decode())['transcript_sha256'],
                                              min(expires, issued + _MAXIMUM_AGE + 1))
    except Exception:
        raise CustodyDenied('INITIAL_LOGIN_CURRENTNESS_RECEIPT_DENIED') from None
