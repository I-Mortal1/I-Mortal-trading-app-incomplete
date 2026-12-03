"""Bounded review-authority protocol for a host-admitted private channel.

The host provides and authenticates the channel context out of band. Neither
the public nonce nor the transcript digest authenticates the channel.
"""

import re
from threading import Lock
from types import MethodType

from .common import CustodyDenied, canonical, digest, hex_digest, strict_json
from .native_tls_handoff import NativeTlsHandoff
from .zksync_v3_native_admission import (
    ZksyncV3NativeReviewAdmission, _PROTOCOL as _ADMISSION_PROTOCOL, _nonzero_digest,
)
from .zksync_v3_quote_authority import (
    ZksyncV3QuoteReviewAuthority, _review_scope, _same_method, describe_review_resource,
)


_REQUEST = 'imortal-zksync-v3-review-authority-v1'
_REPLY = 'imortal-zksync-v3-review-authority-reply-v1'
_ERROR = 'ZKSYNC_V3_REVIEW_AUTHORITY_CHANNEL_REQUIRED'
_ACTIONS = ('consume', 'current', 'retire', 'complete')
_MAX_FRAME_BYTES = 1024
_FRAME_HEADER_BYTES = 4
_MAX_NATIVE_REQUESTS = 32


def describe_native_review_channel(scope, info_digest):
    """Describe the exact public review and handoff for independent host admission."""
    try:
        if type(info_digest) is not str or hex_digest(info_digest) == '0' * 64:
            raise ValueError()
        return digest({'protocol': 'imortal-zksync-v3-native-review-channel-v1',
                       'reviewResourceDigest': describe_review_resource(scope),
                       'channelInfoDigest': info_digest})
    except Exception:
        raise CustodyDenied(_ERROR) from None


def describe_native_review_access(channel_binding, request_digest=None):
    """Domain-bind admission or request authorization to the exact native channel."""
    try:
        values = (channel_binding,) if request_digest is None else (channel_binding, request_digest)
        if any(type(value) is not str or hex_digest(value) == '0' * 64 for value in values):
            raise ValueError()
        return digest({'protocol': 'imortal-zksync-v3-native-review-access-v1',
                       'channelBinding': channel_binding, 'requestDigest': request_digest})
    except Exception:
        raise CustodyDenied(_ERROR) from None


def read_review_authority_frame(read_owned):
    """Read one length-prefixed frame from the host's deadline-bound reader."""
    def read_exact(size):
        body = bytearray()
        try:
            while len(body) < size:
                remaining = size - len(body)
                chunk = read_owned(remaining)
                try:
                    if type(chunk) not in (bytes, bytearray) or not 0 < len(chunk) <= remaining:
                        raise ValueError()
                    body.extend(chunk)
                finally:
                    if type(chunk) is bytearray:
                        chunk[:] = b'\0' * len(chunk)
            return bytes(body)
        finally:
            body[:] = b'\0' * len(body)

    try:
        size = int.from_bytes(read_exact(_FRAME_HEADER_BYTES), 'big')
        if not 0 < size <= _MAX_FRAME_BYTES:
            raise ValueError()
        return read_exact(size)
    except Exception:
        raise CustodyDenied(_ERROR) from None


def encode_review_authority_frame(wire):
    """Wrap one bounded body for a host that owns the transport write."""
    if type(wire) is not bytes or not 0 < len(wire) <= _MAX_FRAME_BYTES:
        raise CustodyDenied(_ERROR)
    return len(wire).to_bytes(_FRAME_HEADER_BYTES, 'big') + wire


class ZksyncV3NativeReceiptTransport:
    """Fetch public receipts through an independently admitted issuer handoff."""

    def __init__(self, *, channel, info_digest):
        try:
            if type(channel) is not NativeTlsHandoff:
                raise ValueError()
            self._issuer = self._issuer_pin = (channel, _nonzero_digest(info_digest))
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def require_distinct_handoff(self, review_channel, review_info_digest):
        issuer_channel, issuer_info_digest = self._issuer_identity()
        if (type(issuer_channel) is not NativeTlsHandoff or issuer_channel is review_channel
                or _nonzero_digest(issuer_info_digest) == _nonzero_digest(review_info_digest)):
            raise CustodyDenied(_ERROR)

    def _issuer_identity(self):
        if self._issuer is not self._issuer_pin:
            raise CustodyDenied(_ERROR)
        return self._issuer

    def fetch_receipt(self, expected, *, deadline):
        exchange_channel = None
        try:
            issuer = self._issuer_identity()
            channel, info_digest = issuer
            fields = {'protocol', 'channel_binding', 'channel_info_digest', 'access_digest', 'nonce'}
            if (type(expected) is not dict or len(expected) != len(fields)
                    or any(type(key) is not str for key in expected) or set(expected) != fields
                    or type(expected['protocol']) is not str or expected['protocol'] != _ADMISSION_PROTOCOL):
                raise ValueError()
            request = expected.copy()
            for name in fields - {'protocol'}:
                _nonzero_digest(request[name])
            if request['channel_info_digest'] == info_digest:
                raise ValueError()
            info = NativeTlsHandoff.channel_info(channel)
            if info['info_digest'] != info_digest or self._issuer_identity() is not issuer:
                raise ValueError()
            frame = bytearray(encode_review_authority_frame(canonical(request)))
            exchange_channel = channel
            if NativeTlsHandoff.write_owned(channel, frame, deadline=deadline) != len(frame):
                raise ValueError()
            wire = read_review_authority_frame(
                lambda size: NativeTlsHandoff.read_owned(channel, size, deadline=deadline),
            )
            reply = strict_json(wire.decode('ascii'))
            if (type(reply) is not dict or set(reply) != {'payload', 'signature'} or canonical(reply) != wire
                    or NativeTlsHandoff.channel_info(channel) != info
                    or self._issuer_identity() is not issuer):
                raise ValueError()
            return reply
        except Exception:
            if exchange_channel is not None:
                NativeTlsHandoff._retire(exchange_channel)
            raise CustodyDenied(_ERROR) from None


def _request(value):
    if (type(value) is not dict or len(value) != 4 or any(type(key) is not str for key in value)
            or set(value) != {'protocol', 'action', 'nonce', 'scope'}
            or any(type(value[key]) is not str for key in ('protocol', 'action', 'nonce'))
            or value['protocol'] != _REQUEST or value['action'] not in _ACTIONS
            or not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', value['nonce'])):
        raise ValueError()
    raw = value['scope']
    fields = {'operationId', 'peerIds', 'planSha256'}
    claimed = value['action'] != 'consume'
    if claimed:
        fields.add('claimId')
    if value['action'] == 'complete':
        fields.add('resultDigest')
    if (type(raw) is not dict or len(raw) != len(fields) or any(type(key) is not str for key in raw)
            or set(raw) != fields or type(raw['peerIds']) is not list or len(raw['peerIds']) != 2
            or any(type(item) is not str or len(item) != 64 for item in raw['peerIds'])
            or any(type(raw[key]) is not str or len(raw[key]) != 64 for key in fields - {'peerIds'})):
        raise ValueError()
    scope = _review_scope({key: raw[key] for key in ('operationId', 'peerIds', 'planSha256')})
    if claimed:
        scope['claimId'] = hex_digest(raw['claimId'])
        if scope['claimId'] == '0' * 64:
            raise ValueError()
    if value['action'] == 'complete':
        scope['resultDigest'] = hex_digest(raw['resultDigest'])
        if scope['resultDigest'] == '0' * 64:
            raise ValueError()
    return {'protocol': _REQUEST, 'action': value['action'], 'nonce': value['nonce'], 'scope': scope}


class ZksyncV3QuoteAuthorityProtocol:
    def __init__(self, *, authority, channel, authorize_channel):
        if (type(authority) is not ZksyncV3QuoteReviewAuthority or channel is None
                or not callable(authorize_channel)):
            raise CustodyDenied(_ERROR)
        try:
            ZksyncV3QuoteReviewAuthority._bind_protocol(authority)
        except CustodyDenied:
            raise CustodyDenied(_ERROR) from None
        self._authority = authority
        self._channel = channel
        self._authorize = authorize_channel
        self._bindings = (authority, authorize_channel, channel, authority._resource)
        self._ports = (authority.consume_review, authority.is_review_current, authority.retire_review,
                       authority.complete_review)
        self._native_start_lock = Lock()
        self._native_started = False
        self._frame_lock = Lock()

    def _check(self):
        if (self._authority is not self._bindings[0] or self._authorize is not self._bindings[1]
                or self._channel is not self._bindings[2] or self._authority._resource != self._bindings[3]
                or describe_review_resource(self._authority._scope) != self._bindings[3]):
            raise ValueError()
        current = (self._authority.consume_review, self._authority.is_review_current,
                   self._authority.retire_review, self._authority.complete_review)
        if not all(_same_method(actual, expected) for actual, expected in zip(current, self._ports)):
            raise ValueError()

    def handle_wire(self, wire, *, channel):
        """Decode one complete canonical frame provided by the admitted host."""
        if type(channel) is NativeTlsHandoff:
            raise CustodyDenied(_ERROR)
        return self._handle_wire(wire, channel=channel, channel_binding=None)

    def _handle_wire(self, wire, *, channel, channel_binding):
        try:
            if type(wire) is not bytes or not 0 < len(wire) <= _MAX_FRAME_BYTES:
                raise ValueError()
            request = strict_json(wire.decode('ascii'))
            if canonical(request) != wire:
                raise ValueError()
            reply = canonical(self._handle(request, channel=channel, channel_binding=channel_binding))
            if len(reply) > _MAX_FRAME_BYTES:
                raise ValueError()
            return reply
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def serve_native(self, *, channel, expected_channel_binding):
        """Serve one review over the host's already-admitted native handoff."""
        if type(channel) is not NativeTlsHandoff or channel is not self._bindings[2]:
            raise CustodyDenied(_ERROR)
        with self._native_start_lock:
            if self._native_started:
                raise CustodyDenied(_ERROR)
            self._native_started = True
        claim = None
        try:
            self._check()
            initial_info = NativeTlsHandoff.channel_info(channel)
            if (type(expected_channel_binding) is not str
                    or describe_native_review_channel(self._authority._scope, initial_info['info_digest'])
                    != expected_channel_binding):
                raise ValueError()
            authorize = self._authorize
            if (type(authorize) is not MethodType
                    or type(authorize.__self__) is not ZksyncV3NativeReviewAdmission
                    or authorize.__func__ is not ZksyncV3NativeReviewAdmission.authorize):
                raise ValueError()
            ZksyncV3NativeReviewAdmission.require_binding(
                authorize.__self__, channel, expected_channel_binding,
            )
            fetch = authorize.__self__._fetch
            if (type(fetch) is not MethodType or type(fetch.__self__) is not ZksyncV3NativeReceiptTransport
                    or fetch.__func__ is not ZksyncV3NativeReceiptTransport.fetch_receipt):
                raise ValueError()
            ZksyncV3NativeReceiptTransport.require_distinct_handoff(
                fetch.__self__, channel, initial_info['info_digest'],
            )
            admission_digest = describe_native_review_access(expected_channel_binding)
            for _ in range(_MAX_NATIVE_REQUESTS):
                self._authorize_current(channel, admission_digest)
                if NativeTlsHandoff.channel_info(channel) != initial_info:
                    raise ValueError()
                request = read_review_authority_frame(lambda size: NativeTlsHandoff.read_owned(channel, size))
                reply = self._handle_wire(request, channel=channel, channel_binding=expected_channel_binding)
                decoded = strict_json(reply)
                action = decoded['action']
                if action == 'consume':
                    claim = decoded['result']
                self._check()
                if NativeTlsHandoff.channel_info(channel) != initial_info:
                    raise ValueError()
                framed = bytearray(encode_review_authority_frame(reply))
                if NativeTlsHandoff.write_owned(channel, framed) != len(framed):
                    raise ValueError()
                if action in ('complete', 'retire'):
                    claim = None
                    return decoded['result'] is True
            raise ValueError()
        except Exception:
            raise CustodyDenied(_ERROR) from None
        finally:
            try:
                if claim is not None:
                    self._check()
                    self._ports[_ACTIONS.index('retire')](claim)
            except Exception:
                pass
            finally:
                try:
                    NativeTlsHandoff.close(channel)
                except Exception:
                    raise CustodyDenied(_ERROR) from None

    def handle(self, value, *, channel):
        if type(channel) is NativeTlsHandoff:
            raise CustodyDenied(_ERROR)
        return self._handle(value, channel=channel, channel_binding=None)

    def _authorize_current(self, channel, authorization_digest):
        self._check()
        if channel is not self._channel or self._authorize(channel, authorization_digest) is not True:
            raise ValueError()
        self._check()

    def _handle(self, value, *, channel, channel_binding):
        if not self._frame_lock.acquire(blocking=False):
            raise CustodyDenied(_ERROR)
        try:
            request = _request(value)
            action = request['action']
            request_digest = digest(request)
            authorization_digest = request_digest if channel_binding is None else describe_native_review_access(
                channel_binding, request_digest,
            )
            self._authorize_current(channel, authorization_digest)
            retire = self._ports[_ACTIONS.index('retire')]
            result = self._ports[_ACTIONS.index(action)](request['scope'])
            try:
                self._authorize_current(channel, authorization_digest)
            except Exception:
                if action == 'consume':
                    try:
                        self._check()
                        retire(result)
                    except Exception:
                        pass
                raise
            return {'protocol': _REPLY, 'action': action, 'nonce': request['nonce'],
                    'requestDigest': request_digest, 'result': result}
        except Exception:
            raise CustodyDenied(_ERROR) from None
        finally:
            self._frame_lock.release()
