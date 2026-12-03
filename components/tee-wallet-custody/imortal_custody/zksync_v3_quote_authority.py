"""Pending protected-host adapter for one historical ZKsync review.

The host supplies an independently issued challenge and root receipt. This
adapter never issues either and never selects peers or opens a transport.
"""

from threading import Lock
from types import MethodType

from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .journal import AuthorizationJournal
from .operation_authority import UserOperationAuthority


_PLAN = '1e781b2872957ba62263a490b0cd8525a90520cf39560bc69e6ae4632f591f2d'
_ERROR = 'ZKSYNC_V3_REVIEW_AUTHORITY_REQUIRED'


def _same_method(actual, expected):
    return actual is expected or (type(actual) is MethodType and type(expected) is MethodType
                                  and actual.__self__ is expected.__self__ and actual.__func__ is expected.__func__)


def _review_scope(value):
    scope = snapshot_public_json(value)
    if type(scope) is not dict or set(scope) != {'operationId', 'peerIds', 'planSha256'}:
        raise ValueError()
    peers = scope['peerIds']
    if (scope['planSha256'] != _PLAN or hex_digest(scope['operationId']) == '0' * 64
            or type(peers) is not list or len(peers) != 2 or peers[0] == peers[1]
            or any(hex_digest(peer) == '0' * 64 for peer in peers)):
        raise ValueError()
    return scope


def describe_review_resource(scope):
    """The issuer binds this exact digest into the root-authorized resource."""
    try:
        return digest({'protocol': 'imortal-zksync-v3-quote-review-v1', 'scope': _review_scope(scope)})
    except Exception:
        raise CustodyDenied(_ERROR) from None


class ZksyncV3QuoteReviewAuthority:
    def __init__(self, *, authority, scope, challenge, root_receipt):
        try:
            if type(authority) is not UserOperationAuthority or type(authority.journal) is not AuthorizationJournal:
                raise ValueError()
            self._scope = _review_scope(scope)
            self._resource = describe_review_resource(self._scope)
            self._challenge = snapshot_public_json(challenge)
            self._receipt = snapshot_public_json(root_receipt)
            if (self._challenge['scope']['operation'] != 'egress.request'
                    or self._challenge['scope']['resource_digest'] != self._resource):
                raise ValueError()
            self._request_id = hex_digest(self._challenge['request_id'])
            self._claim_id = digest({'protocol': 'imortal-zksync-v3-quote-claim-v1',
                                     'request_id': self._request_id, 'resource_digest': self._resource})
            self._authority = authority
            self._context = authority._context()
            self._read_context = authority._context
            self._check_context = authority._context_current
            self._ports = (authority.consume, authority.revalidate, authority.journal.current,
                           authority.finish, authority.revalidate_completed)
            self._lock = Lock()
            self._protocol_bound = False
            self._attempted = False
            self._operation = None
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def _bind_protocol(self):
        with self._lock:
            if self._protocol_bound or self._attempted:
                raise CustodyDenied(_ERROR)
            self._protocol_bound = True

    def _check(self):
        authority = self._authority
        if (authority.journal is not self._context[0][0]
                or not _same_method(authority._context, self._read_context)
                or not _same_method(authority._context_current, self._check_context)
                or not all(_same_method(actual, expected) for actual, expected in zip(
                    (authority.consume, authority.revalidate, authority.journal.current,
                     authority.finish, authority.revalidate_completed), self._ports))):
            raise ValueError()
        self._check_context(self._context)

    def consume_review(self, scope):
        operation = None
        try:
            if _review_scope(scope) != self._scope:
                raise ValueError()
            with self._lock:
                if self._attempted:
                    raise ValueError()
                self._attempted = True
            self._check()
            consume, revalidate, current, _, _ = self._ports
            stored = snapshot_public_json(current(self._request_id))
            self._check()
            if not stored or stored['state'] != 'issued':
                raise ValueError()
            operation = snapshot_public_json(consume(self._challenge, self._receipt, resource_digest=self._resource))
            self._check()
            if (operation['request_id'] != self._request_id or operation['resource_digest'] != self._resource
                    or revalidate(operation) is not True):
                raise ValueError()
            self._check()
            with self._lock:
                self._operation = operation
            return snapshot_public_json({**self._scope, 'claimId': self._claim_id})
        except Exception:
            if operation is not None:
                self._retire_if_open(operation)
            raise CustodyDenied(_ERROR) from None

    def is_review_current(self, claim):
        try:
            if snapshot_public_json(claim) != {**self._scope, 'claimId': self._claim_id}:
                raise ValueError()
            with self._lock:
                operation = self._operation
            self._check()
            if operation is None or self._ports[1](operation) is not True:
                raise ValueError()
            self._check()
            with self._lock:
                if self._operation is not operation:
                    raise ValueError()
            return True
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def _take_operation(self, claim):
        if snapshot_public_json(claim) != {**self._scope, 'claimId': self._claim_id}:
            raise ValueError()
        with self._lock:
            operation = self._operation
            if operation is None:
                raise ValueError()
            self._operation = None
        return operation

    def _retire_if_open(self, operation):
        try:
            self._check()
            stored = snapshot_public_json(self._ports[2](operation['request_id']))
            self._check()
            # Preserve a completed result if the commit acknowledgement was lost.
            if (stored and stored['state'] == 'signing'
                    and stored['request_digest'] == operation['scope_digest']):
                self._ports[3](operation)
        except Exception:
            pass

    def retire_review(self, claim):
        """Close a consumed review without committing a result."""
        try:
            operation = self._take_operation(claim)
            self._check()
            try:
                was_current = self._ports[1](operation) is True
            except CustodyDenied:
                was_current = False
            self._check()
            self._ports[3](operation)
            self._check()
            stored = snapshot_public_json(self._ports[2](self._request_id))
            self._check()
            if not stored or stored['state'] != 'uncertain':
                raise ValueError()
            return was_current
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def complete_review(self, completion):
        """Commit the exact quote digest and revalidate the completed operation."""
        operation = None
        try:
            completion = snapshot_public_json(completion)
            if type(completion) is not dict:
                raise ValueError()
            result_digest = hex_digest(completion.pop('resultDigest'))
            if result_digest == '0' * 64:
                raise ValueError()
            operation = self._take_operation(completion)
            self._check()
            finish, revalidate_completed = self._ports[3:]
            finish(operation, result_digest=result_digest)
            self._check()
            if revalidate_completed(operation, result_digest=result_digest) is not True:
                raise ValueError()
            self._check()
            return True
        except Exception:
            if operation is not None:
                self._retire_if_open(operation)
            raise CustodyDenied(_ERROR) from None
