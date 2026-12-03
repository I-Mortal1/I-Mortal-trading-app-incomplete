"""I_Mortal candidate public authentication-key record; NO enrollment or authority.

Only detached public metadata enters this validator. Fingerprint inequality does
not prove independent hardware generation, possession, nonexportability or trust.
Callers must not use the returned record to admit a session or issue a capability.
"""
from .common import CustodyDenied, hex_digest, snapshot_public_json

_FIELDS = frozenset({
    'protocol', 'account_ref', 'device_ref', 'registration_ref', 'platform',
    'role', 'key_fingerprint', 'original_anchor_fingerprint',
    'other_role_fingerprints', 'immutable_key_version_ref', 'provenance_digest',
    'policy_digest', 'enrollment_operation_ref', 'authority_epoch',
})
_PLATFORMS = frozenset({'windows', 'linux', 'android', 'ios', 'macos'})


def validate_authentication_key_record(record):
    """Validate a candidate record only, never current authorization or signing."""
    try:
        record = snapshot_public_json(record)
        if type(record) is not dict or set(record) != _FIELDS:
            raise ValueError()
        if (record['protocol'] != 'imortal-authentication-key-record-v1'
                or record['role'] != 'account_authentication'
                or record['platform'] not in _PLATFORMS
                or type(record['authority_epoch']) is not int
                or not 1 <= record['authority_epoch'] < 2**63):
            raise ValueError()
        for name in ('account_ref', 'device_ref', 'registration_ref', 'key_fingerprint',
                     'original_anchor_fingerprint', 'immutable_key_version_ref',
                     'provenance_digest', 'policy_digest', 'enrollment_operation_ref'):
            hex_digest(record[name])
        others = record['other_role_fingerprints']
        if type(others) is not list or len(others) > 16:
            raise ValueError()
        for fingerprint in others:
            hex_digest(fingerprint)
        if len(set(others)) != len(others):
            raise ValueError()
        if (record['key_fingerprint'] == record['original_anchor_fingerprint']
                or record['key_fingerprint'] in others):
            raise ValueError()
        return record
    except Exception:
        raise CustodyDenied('INVALID_AUTHENTICATION_KEY_RECORD') from None


def bind_authentication_key_record(record, *, expected_record):
    """Compare candidate to independently sourced metadata; NOT trust verification.

    Both inputs remain untrusted until an accepted native composition establishes
    their origin. Never expose expected_record selection to a model/browser or
    treat matching self-supplied records as enrollment/possession/JIT evidence.
    All fields match exactly, including the complete ordered role-key inventory.
    """
    try:
        record = validate_authentication_key_record(record)
        expected = validate_authentication_key_record(expected_record)
        if record != expected:
            raise ValueError()
        return record
    except Exception:
        raise CustodyDenied('AUTHENTICATION_KEY_BINDING_REQUIRED') from None
