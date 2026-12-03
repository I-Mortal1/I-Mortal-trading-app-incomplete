"""Read-only membership-role records from a dedicated anchored journal."""

from threading import current_thread

from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient
from imortal_custody.common import CustodyDenied, digest, hex_digest, snapshot_public_json
from imortal_custody.journal import AuthorizationJournal
from membership_intent_binding import _KEY_FIELDS


_PROTOCOL = 'imortal-membership-role-enrollment-v1'
_EVENT_FIELDS = frozenset({'protocol', 'request_id', 'key_record', 'public_spki_hex',
                           'status', 'issued_at', 'expires_at'})
_ROLES = frozenset({'device_linking', 'recovery'})


def _reference(value):
    if type(value) is not str or hex_digest(value) == '0' * 64:
        raise ValueError()
    return value


def membership_role_slot(*, account_ref, device_ref, registration_ref, role):
    if type(role) is not str or role not in _ROLES:
        raise ValueError()
    return digest({
        'protocol': 'imortal-membership-role-slot-v1',
        'account_ref': _reference(account_ref),
        'device_ref': _reference(device_ref),
        'registration_ref': _reference(registration_ref),
        'role': role,
    })


class AnchoredMembershipRoleRegistry:
    """Read enrollment metadata after authenticated checkpoint readback.

    The protected host supplies a dedicated stream. Only its independently
    authorized writer may populate it. A record is not a proof of possession.
    """

    def __init__(self, *, journal, expected_stream):
        try:
            stream = _reference(expected_stream)
            if (type(journal) is not AuthorizationJournal or journal.stream != stream
                    or type(journal.anchor) is not SignedCheckpointClient):
                raise ValueError()
            self._resources = (journal, journal.anchor, stream, current_thread())
        except Exception:
            raise CustodyDenied('MEMBERSHIP_ROLE_REGISTRY_DENIED_OR_UNCERTAIN') from None

    def _check_resources(self, resources):
        journal, anchor, stream, owner = resources
        if (self._resources is not resources or current_thread() is not owner
                or journal.anchor is not anchor or journal.stream != stream):
            raise ValueError()

    def read_enrollment(self, *, account_ref, device_ref, registration_ref, role,
                        immutable_key_version_ref, authority_epoch):
        try:
            scope = dict(account_ref=account_ref, device_ref=device_ref,
                         registration_ref=registration_ref, role=role)
            slot = membership_role_slot(**scope)
            version = _reference(immutable_key_version_ref)
            if type(authority_epoch) is not int or not 1 <= authority_epoch < 2**63:
                raise ValueError()
            resources = self._resources
            self._check_resources(resources)
            event = AuthorizationJournal.current(resources[0], slot)
            self._check_resources(resources)
            event = snapshot_public_json(event)
            if (type(event) is not dict or event.keys() != _EVENT_FIELDS
                    or event['protocol'] != _PROTOCOL or event['request_id'] != slot
                    or event['status'] != 'active'):
                raise ValueError()
            key_record = event['key_record']
            public_hex = event['public_spki_hex']
            if (type(key_record) is not dict or key_record.keys() != _KEY_FIELDS
                    or key_record['protocol'] != 'imortal-membership-key-record-v1'
                    or any(key_record[name] != value for name, value in scope.items())
                    or key_record['immutable_key_version_ref'] != version
                    or type(key_record['authority_epoch']) is not int
                    or key_record['authority_epoch'] != authority_epoch
                    or type(public_hex) is not str or len(public_hex) != 182):
                raise ValueError()
            public_spki = bytes.fromhex(public_hex)
            if public_spki.hex() != public_hex:
                raise ValueError()
            return {'key_record': key_record, 'public_spki': public_spki,
                    'status': event['status'], 'issued_at': event['issued_at'],
                    'expires_at': event['expires_at']}
        except Exception:
            raise CustodyDenied('MEMBERSHIP_ROLE_REGISTRY_DENIED_OR_UNCERTAIN') from None
