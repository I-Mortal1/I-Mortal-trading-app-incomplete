"""Fail-closed enrollment writer for a protected membership-role stream."""

from dataclasses import dataclass
import hashlib
import json

from imortal_custody.authentication_snapshot_signatures import _public
from imortal_custody.common import CustodyDenied, digest, snapshot_public_json
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from imortal_custody.treasury_jit_intent import parse_public_signing_intent
from imortal_custody.zk_authorization import bind_zk_statement_to_jit
from membership_intent_binding import _KEY_FIELDS, _KEY_REFERENCES
from membership_role_registry_journal import (
    AnchoredMembershipRoleRegistry, _PROTOCOL, _reference, membership_role_slot,
)


@dataclass(frozen=True, slots=True)
class MembershipEnrollmentStatements:
    jit: bytes
    expected_jit: bytes
    zk: bytes
    expected_zk: bytes


def _prepare_enrollment(key_record, public_spki, *, issued_at, expires_at):
    key = snapshot_public_json(key_record)
    if (type(key) is not dict or key.keys() != _KEY_FIELDS
            or key['protocol'] != 'imortal-membership-key-record-v1'
            or type(key['authority_epoch']) is not int or not 1 <= key['authority_epoch'] < 2**63
            or type(public_spki) is not bytes or len(public_spki) != 91
            or type(issued_at) is not int or type(expires_at) is not int
            or not 0 <= issued_at < expires_at < 2**63):
        raise ValueError()
    for name in _KEY_REFERENCES:
        _reference(key[name])
    if (len({key['key_fingerprint'], key['original_anchor_fingerprint'],
             key['authentication_key_fingerprint']}) != 3
            or hashlib.sha256(public_spki).hexdigest() != key['key_fingerprint']):
        raise ValueError()
    _public(public_spki)
    slot = membership_role_slot(**{name: key[name] for name in (
        'account_ref', 'device_ref', 'registration_ref', 'role',
    )})
    return {'protocol': _PROTOCOL, 'request_id': slot, 'key_record': key,
            'public_spki_hex': public_spki.hex(), 'status': 'active',
            'issued_at': issued_at, 'expires_at': expires_at}


def _snapshot_active_event(value):
    event = snapshot_public_json(value)
    if (type(event) is not dict or type(event.get('public_spki_hex')) is not str
            or len(event['public_spki_hex']) != 182):
        raise ValueError()
    prepared = _prepare_enrollment(
        event['key_record'], bytes.fromhex(event['public_spki_hex']),
        issued_at=event['issued_at'], expires_at=event['expires_at'],
    )
    if event != prepared:
        raise ValueError()
    return prepared


def _prepare_transition(previous, replacement):
    previous = _snapshot_active_event(previous)
    if replacement is None:
        return previous, {**previous, 'status': 'revoked'}
    replacement = _snapshot_active_event(replacement)
    previous_key = previous['key_record']
    next_key = replacement['key_record']
    if (replacement['request_id'] != previous['request_id']
            or next_key['authority_epoch'] <= previous_key['authority_epoch']
            or next_key['immutable_key_version_ref'] == previous_key['immutable_key_version_ref']
            or next_key['key_fingerprint'] == previous_key['key_fingerprint']
            or replacement['issued_at'] < previous['issued_at']):
        raise ValueError()
    return previous, replacement


def _authorization_window(issued_at, expires_at):
    if (type(issued_at) is not int or type(expires_at) is not int
            or not 0 <= issued_at < expires_at < 2**63 or expires_at - issued_at > 60):
        raise ValueError()


def _bind_authorization_statements(statements, *, operation, issued_at, expires_at, now):
    """Check public binding; the independent authority still verifies proofs and replay."""
    if type(statements) is not MembershipEnrollmentStatements:
        raise ValueError()
    observed = parse_public_signing_intent(statements.jit, now=now)
    expected = parse_public_signing_intent(statements.expected_jit, now=now)
    if observed.canonical != expected.canonical:
        raise ValueError()
    intent = json.loads(expected.canonical)
    if (intent['exact_operation_digest'] != operation or intent['issued_at'] != issued_at
            or intent['expiry'] != expires_at):
        raise ValueError()
    zk = bind_zk_statement_to_jit(statements.zk, statements.expected_zk, expected.canonical, now=now)
    return observed.digest(), zk.digest()


def _commit_role_event(*, journal, expected_stream, previous, replacement,
                       authorize_enrollment, trusted_clock, statements, authorization_issued_at,
                       authorization_expires_at):
    require_accepted_treasury_jit_signing()
    _authorization_window(authorization_issued_at, authorization_expires_at)
    if previous is None:
        event = _snapshot_active_event(replacement)
    else:
        previous, event = _prepare_transition(previous, replacement)
    operation = digest({
        'protocol': 'imortal-membership-role-enroll-initial-v1' if previous is None
                    else 'imortal-membership-role-change-v1',
        'stream': _reference(expected_stream), 'previous': previous, 'event': event,
        'authorization_issued_at': authorization_issued_at,
        'authorization_expires_at': authorization_expires_at,
    })
    registry = AnchoredMembershipRoleRegistry(journal=journal, expected_stream=expected_stream)
    resources = registry._resources
    _, _, _, journal_current = AuthorizationJournal._capture_resources(journal)
    slot = event['request_id']
    last_time = max(authorization_issued_at, event['issued_at'])
    deadline = authorization_expires_at
    if event['status'] == 'active':
        deadline = min(deadline, event['expires_at'])

    def revalidate():
        nonlocal last_time
        registry._check_resources(resources)
        journal_current()
        before = trusted_clock()
        if type(before) is not int or not last_time <= before < deadline:
            raise ValueError()
        jit_digest, zk_digest = _bind_authorization_statements(
            statements, operation=operation, issued_at=authorization_issued_at,
            expires_at=authorization_expires_at, now=before,
        )
        if authorize_enrollment(operation=operation, jit_digest=jit_digest, zk_digest=zk_digest) is not True:
            raise ValueError()
        after = trusted_clock()
        if type(after) is not int or not before <= after < deadline:
            raise ValueError()
        registry._check_resources(resources)
        journal_current()
        last_time = after

    def create(state):
        if (slot in state if previous is None else state.get(slot) != previous):
            raise ValueError()
        revalidate()
        return event

    revalidate()
    committed = AuthorizationJournal._append(journal, create)
    if committed != event or AuthorizationJournal.current(journal, slot) != event:
        raise ValueError()
    revalidate()
    return operation


def enroll_initial_membership_role(
    *, journal, expected_stream, key_record, public_spki, issued_at, expires_at,
    authorize_enrollment, trusted_clock, statements, authorization_issued_at, authorization_expires_at,
):
    """Write an unused slot only after independent, current enrollment approval.

    The protected authority verifies the supplied statements against device
    provenance, role, current epoch, cryptographic proofs, and replay state.
    An uncertain commit requires reconciliation.
    """
    require_accepted_treasury_jit_signing()
    try:
        event = _prepare_enrollment(key_record, public_spki, issued_at=issued_at, expires_at=expires_at)
        return _commit_role_event(
            journal=journal, expected_stream=expected_stream, previous=None, replacement=event,
            authorize_enrollment=authorize_enrollment, trusted_clock=trusted_clock, statements=statements,
            authorization_issued_at=authorization_issued_at, authorization_expires_at=authorization_expires_at,
        )
    except Exception:
        raise CustodyDenied('MEMBERSHIP_ROLE_ENROLLMENT_WRITE_DENIED_OR_UNCERTAIN') from None


def change_membership_role_enrollment(
    *, journal, expected_stream, previous, authorization_issued_at, authorization_expires_at,
    authorize_enrollment, trusted_clock, statements, replacement=None,
):
    """Revoke the exact prior record, or rotate it with an independently approved replacement.

    A replacement supplies key_record, public_spki, issued_at, and expires_at.
    Omit it for revocation. The protected approval binds both records, the
    stream, and the exact authorization window. Reconcile an uncertain commit.
    """
    require_accepted_treasury_jit_signing()
    try:
        if previous is None:
            raise ValueError()
        if replacement is not None:
            if type(replacement) is not dict:
                raise ValueError()
            replacement = replacement.copy()
            if (any(type(name) is not str for name in replacement)
                    or replacement.keys() != {'key_record', 'public_spki', 'issued_at', 'expires_at'}):
                raise ValueError()
            replacement = _prepare_enrollment(**replacement)
        return _commit_role_event(
            journal=journal, expected_stream=expected_stream, previous=previous, replacement=replacement,
            authorize_enrollment=authorize_enrollment, trusted_clock=trusted_clock, statements=statements,
            authorization_issued_at=authorization_issued_at, authorization_expires_at=authorization_expires_at,
        )
    except Exception:
        raise CustodyDenied('MEMBERSHIP_ROLE_ENROLLMENT_WRITE_DENIED_OR_UNCERTAIN') from None
