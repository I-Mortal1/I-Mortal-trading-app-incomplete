"""Pure account lifecycle transitions; not an authorization or persistence API.

The protected lifecycle store must durably CAS every returned state and verify
the caller's independent authorization before invoking these helpers. This
module cannot authenticate a user, verify device/JIT/ZK proof, revoke a provider,
or make a deletion durable. It deliberately has no accepting service defaults.
"""
import re

from .common import CustodyDenied, digest, hex_digest, snapshot_public_json

# The v2 record adds a distinct device-membership epoch and recovery fence.
# V1 records are intentionally not accepted by this exact-shape parser.
PROTOCOL = 'imortal-account-lifecycle-v2'
REQUIRED_REVOCATIONS = (
    'account_sessions',
    'device_memberships',
    'recovery_authority',
    'agent_trading',
    'dex_connections',
    'cex_connections',
    'pending_authorizations',
)
_FIELDS = frozenset({
    'protocol', 'account_ref', 'registration_commit_ref', 'status', 'revision', 'authorization_epoch',
    'updated_at', 'deletion_request_ref', 'authorization_receipt_ref',
    'required_revocations', 'revocation_receipts', 'tombstone_ref',
    'device_authorization_epoch', 'recovery_request_ref', 'recovery_authorization_ref',
    'last_recovery_device_event_ref', 'last_recovery_request_ref',
})
_REF = re.compile(r'^[0-9a-f]{64}$')


def _ref(value):
    if type(value) is not str or _REF.fullmatch(value) is None:
        raise CustodyDenied('ACCOUNT_LIFECYCLE_REFERENCE_REQUIRED')
    return value


def _integer(value, *, minimum=0):
    if type(value) is not int or not minimum <= value < 2**63:
        raise CustodyDenied('ACCOUNT_LIFECYCLE_COUNTER_REQUIRED')
    return value


def _next(value):
    value = _integer(value, minimum=1)
    if value >= 2**63 - 1:
        raise CustodyDenied('ACCOUNT_LIFECYCLE_COUNTER_EXHAUSTED')
    return value + 1


def _state(value):
    try:
        value = snapshot_public_json(value)
        if type(value) is not dict or set(value) != _FIELDS or value['protocol'] != PROTOCOL:
            raise ValueError()
        _ref(value['account_ref'])
        _ref(value['registration_commit_ref'])
        _integer(value['revision'], minimum=1)
        _integer(value['authorization_epoch'], minimum=1)
        _integer(value['device_authorization_epoch'], minimum=1)
        _integer(value['updated_at'])
        if (value['last_recovery_device_event_ref'] is None) != (value['last_recovery_request_ref'] is None):
            raise ValueError()
        if value['last_recovery_device_event_ref'] is not None:
            _ref(value['last_recovery_device_event_ref']);_ref(value['last_recovery_request_ref'])
            if value['last_recovery_device_event_ref'] == value['last_recovery_request_ref']:
                raise ValueError()
        if value['status'] not in {'active', 'recovery_pending', 'deletion_pending', 'deleted'}:
            raise ValueError()
        if type(value['required_revocations']) is not list or type(value['revocation_receipts']) is not dict:
            raise ValueError()
        if any(type(domain) is not str for domain in value['required_revocations']):
            raise ValueError()
        if any(type(domain) is not str for domain in value['revocation_receipts']):
            raise ValueError()
        for receipt in value['revocation_receipts'].values():
            _ref(receipt)
        if value['status'] == 'active':
            if any(value[k] is not None for k in (
                    'deletion_request_ref', 'authorization_receipt_ref', 'tombstone_ref',
                    'recovery_request_ref', 'recovery_authorization_ref')):
                raise ValueError()
            if value['required_revocations'] or value['revocation_receipts']:
                raise ValueError()
        elif value['status'] == 'recovery_pending':
            _ref(value['recovery_request_ref'])
            _ref(value['recovery_authorization_ref'])
            if value['recovery_request_ref'] == value['recovery_authorization_ref']:
                raise ValueError()
            if ({value['recovery_request_ref'], value['recovery_authorization_ref']}
                    & {value['last_recovery_request_ref'], value['last_recovery_device_event_ref']}):
                raise ValueError()
            if value['last_recovery_device_event_ref'] is not None:
                _ref(value['last_recovery_device_event_ref'])
            if any(value[k] is not None for k in (
                    'deletion_request_ref', 'authorization_receipt_ref', 'tombstone_ref')):
                raise ValueError()
            if value['required_revocations'] or value['revocation_receipts']:
                raise ValueError()
        else:
            _ref(value['deletion_request_ref'])
            _ref(value['authorization_receipt_ref'])
            if value['deletion_request_ref'] == value['authorization_receipt_ref']:
                raise ValueError()
            if any(value[k] is not None for k in (
                    'recovery_request_ref', 'recovery_authorization_ref')):
                raise ValueError()
            if value['last_recovery_device_event_ref'] is not None:
                _ref(value['last_recovery_device_event_ref'])
            if (value['required_revocations'] != list(REQUIRED_REVOCATIONS)
                    or any(domain not in REQUIRED_REVOCATIONS for domain in value['revocation_receipts'])):
                raise ValueError()
            receipt_values = list(value['revocation_receipts'].values())
            if (len(set(receipt_values)) != len(receipt_values)
                    or set(receipt_values) & {value['deletion_request_ref'], value['authorization_receipt_ref']}):
                raise ValueError()
            if value['status'] == 'deletion_pending' and value['tombstone_ref'] is not None:
                raise ValueError()
            if value['status'] == 'deleted':
                _ref(value['tombstone_ref'])
                if set(value['revocation_receipts']) != set(REQUIRED_REVOCATIONS):
                    raise ValueError()
        return value
    except CustodyDenied:
        raise
    except Exception:
        raise CustodyDenied('ACCOUNT_LIFECYCLE_STATE_INVALID') from None


def new_active_account_state(*, account_ref, registration_commit_ref,
                             device_authorization_epoch, now):
    """Describe committed registration state; caller verifies both receipts."""
    return {
        'protocol': PROTOCOL,
        'account_ref': _ref(account_ref),
        'registration_commit_ref': _ref(registration_commit_ref),
        'status': 'active',
        'revision': 1,
        'authorization_epoch': 1,
        'updated_at': _integer(now),
        'deletion_request_ref': None,
        'authorization_receipt_ref': None,
        'required_revocations': [],
        'revocation_receipts': {},
        'tombstone_ref': None,
        'device_authorization_epoch': _integer(device_authorization_epoch, minimum=1),
        'recovery_request_ref': None,
        'recovery_authorization_ref': None,
        'last_recovery_device_event_ref': None,
        'last_recovery_request_ref': None,
    }


def begin_account_recovery(state, *, expected_revision, expected_epoch,
                           expected_device_epoch, recovery_request_ref,
                           authorization_receipt_ref, now):
    """Fence access before cross-store recovery; caller verifies proof and CAS."""
    current = _state(state)
    now = _integer(now)
    recovery_request_ref = _ref(recovery_request_ref)
    authorization_receipt_ref = _ref(authorization_receipt_ref)
    if (current['status'] != 'active'
            or current['revision'] != _integer(expected_revision, minimum=1)
            or current['authorization_epoch'] != _integer(expected_epoch, minimum=1)
            or current['device_authorization_epoch'] != _integer(expected_device_epoch, minimum=1)
            or now < current['updated_at']
            or recovery_request_ref == authorization_receipt_ref
            or recovery_request_ref in {current['last_recovery_request_ref'],
                                        current['last_recovery_device_event_ref']}
            or authorization_receipt_ref in {current['last_recovery_request_ref'],
                                              current['last_recovery_device_event_ref']}):
        raise CustodyDenied('ACCOUNT_RECOVERY_NOT_CURRENT')
    return {
        **current,
        'status': 'recovery_pending',
        'revision': _next(current['revision']),
        'authorization_epoch': _next(current['authorization_epoch']),
        'updated_at': now,
        'recovery_request_ref': recovery_request_ref,
        'recovery_authorization_ref': authorization_receipt_ref,
    }


def complete_account_recovery(state, *, recovery_request_ref, device_event_ref,
                              device_authorization_epoch, now):
    """Reopen only after an externally verified newer membership event readback."""
    current = _state(state)
    now = _integer(now)
    recovery_request_ref = _ref(recovery_request_ref)
    device_event_ref = _ref(device_event_ref)
    device_epoch = _integer(device_authorization_epoch, minimum=1)
    if (current['status'] == 'active'
            and current['last_recovery_request_ref'] == recovery_request_ref
            and current['last_recovery_device_event_ref'] == device_event_ref
            and current['device_authorization_epoch'] == device_epoch
            and now >= current['updated_at']):
        return current
    if (current['status'] != 'recovery_pending'
            or current['recovery_request_ref'] != recovery_request_ref
            or device_event_ref in {current['recovery_request_ref'], current['recovery_authorization_ref'],
                                    current['last_recovery_request_ref'],
                                    current['last_recovery_device_event_ref']}
            or device_epoch <= current['device_authorization_epoch']
            or now < current['updated_at']):
        raise CustodyDenied('ACCOUNT_RECOVERY_READBACK_REQUIRED')
    return {
        **current,
        'status': 'active',
        'revision': _next(current['revision']),
        'updated_at': now,
        'device_authorization_epoch': device_epoch,
        'recovery_request_ref': None,
        'recovery_authorization_ref': None,
        'last_recovery_device_event_ref': device_event_ref,
        'last_recovery_request_ref': recovery_request_ref,
    }


def describe_account_deletion(state, *, challenge_ref, owner_device_ref,
                              session_binding_ref, issued_at, expires_at, now):
    """Derive the request reference for exact-account deletion authorization.

    The protected caller must verify the owner-device proof and independent
    JIT/ZK authorization over this reference, consume the challenge once, and
    commit against the same lifecycle state. Times are integer Unix seconds,
    including the lifecycle state's update time.
    """
    current = _state(state)
    issued_at, expires_at, now = map(_integer, (issued_at, expires_at, now))
    sources = (challenge_ref, owner_device_ref, session_binding_ref,
               current['account_ref'], current['registration_commit_ref'])
    refs = {_ref(value) for value in sources}
    if (current['status'] != 'active'
            or not current['updated_at'] <= issued_at <= now < expires_at
            or expires_at - issued_at > 60
            or len(refs) != len(sources) or '0' * 64 in refs
            or challenge_ref in (current['last_recovery_request_ref'],
                                 current['last_recovery_device_event_ref'])):
        raise CustodyDenied('ACCOUNT_DELETION_INTENT_NOT_CURRENT')
    return digest({
        'protocol': 'imortal-account-deletion-intent-v1',
        'account_ref': current['account_ref'],
        'registration_commit_ref': current['registration_commit_ref'],
        'lifecycle_revision': current['revision'],
        'authorization_epoch': current['authorization_epoch'],
        'device_authorization_epoch': current['device_authorization_epoch'],
        'challenge_ref': challenge_ref,
        'owner_device_ref': owner_device_ref,
        'session_binding_ref': session_binding_ref,
        'issued_at': issued_at,
        'expires_at': expires_at,
        'required_revocations': REQUIRED_REVOCATIONS,
    })


def begin_account_deletion(state, *, expected_revision, expected_epoch,
                           expected_device_epoch, deletion_request_ref,
                           authorization_receipt_ref, now):
    """Fence account access; authorization verification and durable CAS are external."""
    current = _state(state)
    now = _integer(now)
    deletion_request_ref = _ref(deletion_request_ref)
    authorization_receipt_ref = _ref(authorization_receipt_ref)
    if (current['status'] != 'active' or current['revision'] != _integer(expected_revision, minimum=1)
            or current['authorization_epoch'] != _integer(expected_epoch, minimum=1)
            or current['device_authorization_epoch'] != _integer(expected_device_epoch, minimum=1)
            or now < current['updated_at']
            or deletion_request_ref == authorization_receipt_ref):
        raise CustodyDenied('ACCOUNT_LIFECYCLE_NOT_CURRENT')
    return {
        **current,
        'status': 'deletion_pending',
        'revision': _next(current['revision']),
        'authorization_epoch': _next(current['authorization_epoch']),
        'updated_at': now,
        'deletion_request_ref': deletion_request_ref,
        'authorization_receipt_ref': authorization_receipt_ref,
        'required_revocations': list(REQUIRED_REVOCATIONS),
        'revocation_receipts': {},
        'tombstone_ref': None,
        'recovery_request_ref': None,
        'recovery_authorization_ref': None,
    }


def record_account_revocation(state, *, deletion_request_ref, domain, receipt_ref, now):
    """Record one independently verified revocation receipt in the pending state."""
    current = _state(state)
    now = _integer(now)
    if (current['status'] != 'deletion_pending'
            or current['deletion_request_ref'] != _ref(deletion_request_ref)
            or type(domain) is not str or domain not in REQUIRED_REVOCATIONS
            or now < current['updated_at']):
        raise CustodyDenied('ACCOUNT_REVOCATION_RECEIPT_NOT_CURRENT')
    receipt_ref = _ref(receipt_ref)
    previous = current['revocation_receipts'].get(domain)
    if previous is not None and previous != receipt_ref:
        raise CustodyDenied('ACCOUNT_REVOCATION_RECEIPT_CONFLICT')
    if (receipt_ref in {current['deletion_request_ref'], current['authorization_receipt_ref']}
            or any(other != domain and ref == receipt_ref
                   for other, ref in current['revocation_receipts'].items())):
        raise CustodyDenied('ACCOUNT_REVOCATION_RECEIPT_NOT_DISTINCT')
    receipts = dict(current['revocation_receipts'])
    receipts[domain] = receipt_ref
    if previous == receipt_ref:
        return current
    return {**current, 'revision': _next(current['revision']),
            'updated_at': now, 'revocation_receipts': receipts}


def complete_account_deletion(state, *, deletion_request_ref, final_readback_ref, now):
    """Create a minimal terminal tombstone only after all revocation readbacks."""
    current = _state(state)
    now = _integer(now)
    if (current['status'] != 'deletion_pending'
            or current['deletion_request_ref'] != _ref(deletion_request_ref)
            or set(current['revocation_receipts']) != set(REQUIRED_REVOCATIONS)
            or now < current['updated_at']):
        raise CustodyDenied('ACCOUNT_DELETION_REVOCATIONS_INCOMPLETE')
    final_readback_ref = _ref(final_readback_ref)
    if (final_readback_ref in {current['deletion_request_ref'], current['authorization_receipt_ref']}
            or final_readback_ref in current['revocation_receipts'].values()):
        raise CustodyDenied('ACCOUNT_DELETION_READBACK_NOT_DISTINCT')
    tombstone = digest({
        'protocol': 'imortal-account-deletion-tombstone-v1',
        'account_ref': current['account_ref'],
        'registration_commit_ref': current['registration_commit_ref'],
        'deletion_request_ref': current['deletion_request_ref'],
        'authorization_receipt_ref': current['authorization_receipt_ref'],
        'revocation_receipts': current['revocation_receipts'],
        'final_readback_ref': final_readback_ref,
    })
    return {**current, 'status': 'deleted', 'revision': _next(current['revision']),
            'updated_at': now, 'tombstone_ref': tombstone}


def require_active_account_state(state, *, account_ref, authorization_epoch,
                                 device_authorization_epoch):
    """Deny pending state or either mismatched/stale lifecycle epoch."""
    current = _state(state)
    if (current['status'] != 'active' or current['account_ref'] != _ref(account_ref)
            or current['authorization_epoch'] != _integer(authorization_epoch, minimum=1)
            or current['device_authorization_epoch'] != _integer(device_authorization_epoch, minimum=1)):
        raise CustodyDenied('ACCOUNT_LIFECYCLE_NOT_ACTIVE')
    return current
