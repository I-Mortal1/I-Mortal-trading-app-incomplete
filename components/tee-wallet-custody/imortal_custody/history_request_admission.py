"""Unselected, independently anchored one-use admission for history requests."""

from inspect import getattr_static
from types import FunctionType, MethodType
from uuid import UUID

from .common import CustodyDenied, digest, snapshot_public_json
from .history_chunk_records import _identity_text
from .journal import AuthorizationJournal


_DENIED = 'PROTECTED_HISTORY_REQUEST_ADMISSION_DENIED_OR_UNCERTAIN'
_STATE = 'history-request-admission-burned-v1'
_OPERATIONS = frozenset({'read-chunk', 'put-chunk', 'read-manifest', 'publish-manifest'})
_SCOPE = frozenset({'accountId', 'ownerDeviceId', 'sessionId'})
_EVENT_FIELDS = frozenset({'request_id', 'request_digest', 'binding_digest', 'burned_at', 'state'})
_MAX_TIME = 2**53 - 1


def _is_digest(value):
    return (type(value) is str and len(value) == 64 and value != '0' * 64
            and all(char in '0123456789abcdef' for char in value))


def history_request_binding(owner, *, scope, operation, nonce, request_digest):
    """Build the public binding the admitted authorization service must verify."""
    owner, scope = snapshot_public_json(owner), snapshot_public_json(scope)
    if (type(owner) is not dict or set(owner) != _SCOPE | {'agentId'}
            or not all(_identity_text(field) for field in owner.values())
            or type(scope) is not dict or set(scope) != _SCOPE | {'page'}
            or any(scope[key] != owner[key] for key in _SCOPE)
            or type(scope['page']) is not int or not 1 <= scope['page'] <= 1000
            or type(operation) is not str or operation not in _OPERATIONS
            or type(nonce) is not str or len(nonce) != 36 or str(UUID(nonce, version=4)) != nonce
            or not _is_digest(request_digest)):
        raise ValueError()
    return digest({'protocol': 'imortal-history-request-admission-v1', 'owner': owner, 'scope': scope,
                   'operation': operation, 'nonce': nonce, 'request_digest': request_digest})


class AnchoredHistoryRequestAdmission:
    """Consume the exact request on a dedicated stream before allowing dispatch.

    The verifier must independently admit current channel-bound authorization.
    A full stream denies further admissions until an approved rotation exists.
    """

    def __init__(self, *, journal, expected_stream, verify, clock, max_events):
        if (type(journal) is not AuthorizationJournal or not _is_digest(expected_stream)
                or journal.stream != expected_stream or journal.db is None
                or any(type(port) not in (FunctionType, MethodType) for port in (verify, clock))
                or type(max_events) is not int or not 1 <= max_events <= 4096):
            raise CustodyDenied(_DENIED)
        self._resources = (journal, journal.anchor, journal.db, expected_stream)
        self._verify, self._clock, self._max_events = verify, clock, max_events
        self._append = MethodType(AuthorizationJournal._append, journal)
        self._current = MethodType(AuthorizationJournal._current, journal)
        self._check()

    def _check(self):
        journal, anchor, db, stream = self._resources
        if (getattr_static(journal, 'anchor') is not anchor or getattr_static(journal, 'db') is not db
                or getattr_static(journal, 'stream') != stream
                or getattr_static(journal, '_append') is not self._append.__func__
                or getattr_static(journal, '_current') is not self._current.__func__):
            raise CustodyDenied(_DENIED)

    def authorize_request(self, owner, *, scope, operation, nonce, request_digest):
        try:
            binding = history_request_binding(owner, scope=scope, operation=operation,
                                              nonce=nonce, request_digest=request_digest)
            slot = digest({'protocol': 'imortal-history-request-nonce-v1', 'nonce': nonce})
            latest = -1

            def now():
                nonlocal latest
                self._check()
                value = self._clock()
                self._check()
                if type(value) is not int or not 0 <= value <= _MAX_TIME or value < latest:
                    raise ValueError()
                latest = value
                return value

            def verified():
                current = now()
                lease = snapshot_public_json(self._verify(binding))
                self._check()
                if (type(lease) is not dict
                        or set(lease) != {'bindingDigest', 'issuedAt', 'expiresAt'}
                        or lease['bindingDigest'] != binding
                        or type(lease['issuedAt']) is not int or type(lease['expiresAt']) is not int
                        or not 0 <= lease['issuedAt'] <= current < lease['expiresAt'] <= _MAX_TIME
                        or lease['expiresAt'] - lease['issuedAt'] > 60
                        or now() >= lease['expiresAt']):
                    raise ValueError()
                return lease

            lease = verified()

            def make_event(state):
                if verified() != lease:
                    raise ValueError()
                issued_at = latest
                if len(state) >= self._max_events or slot in state:
                    raise ValueError()
                for key, row in state.items():
                    if (type(row) is not dict or set(row) != _EVENT_FIELDS or row['request_id'] != key
                            or row['state'] != _STATE or not _is_digest(row['request_digest'])
                            or not _is_digest(row['binding_digest']) or type(row['burned_at']) is not int
                            or not 0 <= row['burned_at'] <= issued_at):
                        raise ValueError()
                return {'request_id': slot, 'request_digest': request_digest,
                        'binding_digest': binding, 'burned_at': issued_at, 'state': _STATE}

            event = self._append(make_event)
            self._check()
            sequence, _, state = self._current()
            if (sequence != len(state) or state.get(slot) != event
                    or any(row.get('state') != _STATE for row in state.values()) or verified() != lease):
                raise ValueError()
            return True
        except Exception:
            raise CustodyDenied(_DENIED) from None
