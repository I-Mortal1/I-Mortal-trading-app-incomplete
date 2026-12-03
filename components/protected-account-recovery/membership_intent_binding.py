"""I_Mortal candidate comparison for public device-membership JIT intent.

The protected caller must supply its own expected intent, plan and subject.
This comparison grants no authority and does not consume a nonce, verify
possession or admit a membership change.
"""

import json

from imortal_custody.account_devices import ProtectedAccountDevices
from imortal_custody.common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from imortal_custody.treasury_jit_intent import parse_public_signing_intent


_AUDIENCE = 'imortal-protected-account-device-membership'
_PLAN_INPUTS = (
    'registration_ref', 'action', 'revision', 'target_device_ref',
    'intent_ref', 'evidence_ref', 'policy_digest',
)
_RECOVERY_ACTIONS = frozenset({'request-recovery', 'complete-recovery', 'cancel-recovery'})
_PROOF_DOMAIN = b'I-MORTAL:ACCOUNT-DEVICE-MEMBERSHIP:V1\n'
_KEY_REFERENCES = frozenset({
    'account_ref', 'device_ref', 'registration_ref', 'key_fingerprint',
    'original_anchor_fingerprint', 'authentication_key_fingerprint',
    'immutable_key_version_ref', 'provenance_digest',
})
_KEY_FIELDS = _KEY_REFERENCES | {'protocol', 'role', 'authority_epoch'}


def _bind_membership_intent(raw, *, expected_raw, subject, plan, now):
    try:
        subject, plan = snapshot_public_json([subject, plan])
        if type(subject) is not dict or type(plan) is not dict:
            raise ValueError()
        current_plan = ProtectedAccountDevices.describe(
            subject=subject, **{field: plan[field] for field in _PLAN_INPUTS},
        )
        references = (
            *subject.values(), *(plan[field] for field in _PLAN_INPUTS
                                  if field not in {'action', 'revision'}),
        )
        if plan != current_plan or '0' * 64 in references:
            raise ValueError()

        observed = parse_public_signing_intent(raw, now=now)
        expected = parse_public_signing_intent(expected_raw, now=now)
        if observed.canonical != expected.canonical:
            raise ValueError()
        intent = json.loads(expected.canonical)
        role = 'recovery' if plan['action'] in _RECOVERY_ACTIONS else 'device_linking'
        if (intent['role'] != role or intent['audience'] != _AUDIENCE
                or intent['account'] != subject['account_ref']
                or intent['device'] != subject['device_ref']
                or intent['session'] != subject['session_ref']
                or intent['exact_operation_digest'] != digest(current_plan)):
            raise ValueError()
        return observed, intent, current_plan
    except (CustodyDenied, KeyError, ValueError, TypeError):
        raise CustodyDenied('MEMBERSHIP_INTENT_BINDING_REQUIRED') from None


def require_membership_intent(raw, *, expected_raw, subject, plan, now):
    """Compare exact public membership bytes to protected caller-owned intent."""
    _bind_membership_intent(raw, expected_raw=expected_raw, subject=subject, plan=plan, now=now)


def _bind_membership_proof(raw, *, expected_raw, subject, plan, key_record, expected_key_record, now):
    try:
        observed, intent, current_plan = _bind_membership_intent(
            raw, expected_raw=expected_raw, subject=subject, plan=plan, now=now,
        )
        key, expected = snapshot_public_json([key_record, expected_key_record])
        if type(key) is not dict or type(expected) is not dict or set(key) != _KEY_FIELDS or key != expected:
            raise ValueError()
        if (key['protocol'] != 'imortal-membership-key-record-v1'
                or any(hex_digest(key[name]) == '0' * 64 for name in _KEY_REFERENCES)
                or key['role'] != intent['role']
                or key['account_ref'] != intent['account']
                or key['device_ref'] != intent['device']
                or key['registration_ref'] != current_plan['registration_ref']
                or key['immutable_key_version_ref'] != intent['immutable_key_version']
                or type(key['authority_epoch']) is not int
                or key['authority_epoch'] != intent['authority_epoch']
                or len({key['key_fingerprint'], key['original_anchor_fingerprint'],
                        key['authentication_key_fingerprint']}) != 3):
            raise ValueError()
        message = _PROOF_DOMAIN + canonical({
            'intent_digest': observed.digest(),
            'key_record_digest': digest(key),
        })
        return intent, message
    except (CustodyDenied, KeyError, ValueError, TypeError):
        raise CustodyDenied('MEMBERSHIP_PROOF_BINDING_REQUIRED') from None


def membership_proof_message(raw, *, expected_raw, subject, plan, key_record, expected_key_record, now):
    """Bind an actor's public role key to a domain-separated proof preimage.

    The protected caller resolves the expected enrollment record independently.
    The target's own proof, native provenance, signature verification and
    currentness checks remain the caller's responsibility.
    """
    _, message = _bind_membership_proof(
        raw, expected_raw=expected_raw, subject=subject, plan=plan,
        key_record=key_record, expected_key_record=expected_key_record, now=now,
    )
    return message
