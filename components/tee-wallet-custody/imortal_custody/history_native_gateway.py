"""Unselected history dispatch for a separately admitted native channel."""

from inspect import getattr_static
from types import FunctionType, MethodType
from uuid import UUID

from .common import CustodyDenied, snapshot_public_json, strict_json
from .history_chunk_records import AnchoredHistoryChunkRecords, _identity_text
from .history_manifest_records import AnchoredHistoryManifestRecords, _sha, _wire


_REQUEST = 'imortal-history-native-request-v1'
_REPLY = 'imortal-history-native-reply-v1'
_DENIED = 'PROTECTED_HISTORY_NATIVE_DENIED_OR_UNCERTAIN'
_MAX_BYTES = 49152
_OWNER_FIELDS = {'accountId', 'ownerDeviceId', 'sessionId', 'agentId'}
_SCOPE_FIELDS = {'accountId', 'ownerDeviceId', 'sessionId', 'page'}


class HistoryNativeGateway:
    """The host supplies the authenticated owner, channel and one-use admission.

    Receipt binding is application-level correlation under the protected
    channel. This component never selects a transport or proves peer identity.
    """

    def __init__(self, *, chunks, manifests, authorize_request):
        if (type(chunks) is not AnchoredHistoryChunkRecords
                or type(manifests) is not AnchoredHistoryManifestRecords
                or type(authorize_request) not in (FunctionType, MethodType)
                or getattr_static(manifests, '_chunks') is not chunks):
            raise CustodyDenied(_DENIED)
        self._authorize = authorize_request
        self._ports = {
            'put-chunk': (MethodType(AnchoredHistoryChunkRecords.put_immutable, chunks), {'reference', 'chunk'}),
            'read-chunk': (MethodType(AnchoredHistoryChunkRecords.read, chunks), {'reference'}),
            'read-manifest': (MethodType(AnchoredHistoryManifestRecords.read_current, manifests), None),
            'publish-manifest': (MethodType(AnchoredHistoryManifestRecords.compare_and_publish, manifests),
                                 {'expected', 'manifest'}),
        }
        self._current()

    def _current(self):
        for method, _ in self._ports.values():
            if getattr_static(method.__self__, method.__func__.__name__) is not method.__func__:
                raise ValueError()

    def exchange(self, frame, *, authenticated_owner, channel_current):
        try:
            if (type(frame) is not str or len(frame) > _MAX_BYTES
                    or type(channel_current) not in (FunctionType, MethodType)):
                raise ValueError()
            raw = frame.encode('utf-8')
            if not 0 < len(raw) <= _MAX_BYTES:
                raise ValueError()
            request = snapshot_public_json(strict_json(raw))
            if (type(request) is not dict
                    or set(request) != {'protocol', 'operation', 'nonce', 'owner', 'scope', 'payload'}
                    or request['protocol'] != _REQUEST or _wire(request) != raw):
                raise ValueError()
            nonce, operation = request['nonce'], request['operation']
            if (type(nonce) is not str or len(nonce) != 36 or str(UUID(nonce, version=4)) != nonce
                    or type(operation) is not str or operation not in self._ports):
                raise ValueError()
            owner, scope, payload = request['owner'], request['scope'], request['payload']
            peer = snapshot_public_json(authenticated_owner)
            if (type(owner) is not dict or set(owner) != _OWNER_FIELDS
                    or not all(_identity_text(field) for field in owner.values())
                    or peer != owner or type(scope) is not dict or set(scope) != _SCOPE_FIELDS
                    or any(scope[key] != owner[key] for key in _SCOPE_FIELDS - {'page'})
                    or type(scope['page']) is not int or not 1 <= scope['page'] <= 1000):
                raise ValueError()
            method, fields = self._ports[operation]
            if ((fields is None and payload is not None)
                    or (fields is not None and (type(payload) is not dict or set(payload) != fields))):
                raise ValueError()
            request_digest = _sha(raw)
            self._current()
            if (channel_current() is not True
                    or self._authorize(dict(owner), scope=dict(scope), operation=operation,
                                       nonce=nonce, request_digest=request_digest) is not True
                    or channel_current() is not True):
                raise ValueError()
            self._current()
            if operation == 'put-chunk':
                result = method(owner, scope, payload['reference'], payload['chunk'])
            elif operation == 'read-chunk':
                result = method(owner, scope, payload['reference'])
            elif operation == 'read-manifest':
                result = method(owner, scope)
            else:
                result = method(owner, scope, payload['expected'], payload['manifest'])
            if channel_current() is not True:
                raise ValueError()
            self._current()
            reply = _wire({'protocol': _REPLY, 'operation': operation, 'nonce': nonce,
                           'requestDigest': request_digest, 'result': result})
            if len(reply) > _MAX_BYTES:
                raise ValueError()
            return reply.decode('utf-8')
        except Exception:
            raise CustodyDenied(_DENIED) from None
