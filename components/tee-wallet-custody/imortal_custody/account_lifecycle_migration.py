"""Pure state candidates for reconciling pre-lifecycle account rows.

This module is not a persistence, authorization, identity, or route API. Its
outputs become authoritative only after a protected caller verifies the
profile commit and device-membership event, commits a durable unique operation
record, and reads that exact operation back. Callers must keep access denied
when any of those steps is absent or uncertain.
"""
import re

from .common import CustodyDenied
from .account_lifecycle_state import new_active_account_state

MIGRATION_PROTOCOL = 'imortal-account-lifecycle-migration-v1'
_FIELDS = frozenset({'protocol', 'account_ref', 'status', 'revision',
                     'authorization_epoch', 'device_authorization_epoch',
                     'updated_at'})
_REF = re.compile(r'^[0-9a-f]{64}$')


def _ref(value, code='ACCOUNT_LIFECYCLE_REFERENCE_REQUIRED'):
    if type(value) is not str or _REF.fullmatch(value) is None:
        raise CustodyDenied(code)
    return value


def _counter(value, *, minimum=1):
    if type(value) is not int or not minimum <= value < 2**63:
        raise CustodyDenied('ACCOUNT_LIFECYCLE_COUNTER_REQUIRED')
    return value


def _pending(value):
    try:
        if (type(value) is not dict or set(value) != _FIELDS
                or value['protocol'] != MIGRATION_PROTOCOL
                or value['status'] != 'migration_pending'):
            raise ValueError()
        _ref(value['account_ref'])
        _counter(value['revision'])
        _counter(value['authorization_epoch'])
        _counter(value['device_authorization_epoch'])
        _counter(value['updated_at'], minimum=0)
        return value
    except CustodyDenied:
        raise
    except Exception:
        raise CustodyDenied('ACCOUNT_MIGRATION_STATE_INVALID') from None


def new_migration_pending_state(*, account_ref, device_authorization_epoch, now):
    """Create a deny-only marker for a legacy account awaiting reconciliation."""
    return {
        'protocol': MIGRATION_PROTOCOL,
        'account_ref': _ref(account_ref),
        'status': 'migration_pending',
        'revision': 1,
        'authorization_epoch': 1,
        'device_authorization_epoch': _counter(device_authorization_epoch),
        'updated_at': _counter(now, minimum=0),
    }


def reconcile_migration_pending_state(state, *, expected_revision,
                                      expected_authorization_epoch,
                                      reconciliation_request_ref,
                                      profile_commit_ref, device_event_ref,
                                      device_authorization_epoch, now):
    """Describe activation after externally verified profile/device readbacks.

    The request, profile commit, and device event references are all distinct.
    A durable store must enforce request uniqueness for the account's full
    history; this pure helper cannot prevent replay across calls or restarts.
    """
    current = _pending(state)
    expected_revision = _counter(expected_revision)
    expected_authorization_epoch = _counter(expected_authorization_epoch)
    reconciliation_request_ref = _ref(reconciliation_request_ref)
    profile_commit_ref = _ref(profile_commit_ref)
    device_event_ref = _ref(device_event_ref)
    device_epoch = _counter(device_authorization_epoch)
    now = _counter(now, minimum=0)
    if (current['revision'] != expected_revision
            or current['authorization_epoch'] != expected_authorization_epoch
            or device_epoch <= current['device_authorization_epoch']
            or now < current['updated_at']
            or len({reconciliation_request_ref, profile_commit_ref,
                    device_event_ref}) != 3
            or current['account_ref'] in {
                reconciliation_request_ref, profile_commit_ref,
                device_event_ref}):
        raise CustodyDenied('ACCOUNT_MIGRATION_READBACK_REQUIRED')
    if current['revision'] >= 2**63 - 1 or current['authorization_epoch'] >= 2**63 - 1:
        raise CustodyDenied('ACCOUNT_LIFECYCLE_COUNTER_EXHAUSTED')
    active = new_active_account_state(
        account_ref=current['account_ref'],
        registration_commit_ref=profile_commit_ref,
        device_authorization_epoch=device_epoch,
        now=now)
    active['revision'] = current['revision'] + 1
    active['authorization_epoch'] = current['authorization_epoch'] + 1
    return active
