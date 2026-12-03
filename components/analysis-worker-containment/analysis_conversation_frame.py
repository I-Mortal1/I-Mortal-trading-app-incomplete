"""Validate complete public conversation frames after the supervisor confirms EOF."""

import asyncio
import hashlib
import hmac
import json
import math
import re
from dataclasses import dataclass
from threading import current_thread
from types import MappingProxyType


_MAX_PAYLOAD = 32768
_REASONS = frozenset(('unsupported', 'expired', 'revoked', 'unavailable'))
_REQUEST_PROTOCOL = 'imortal-analysis-conversation-request-v1'
_RESPONSE_PROTOCOL = 'imortal-analysis-conversation-response-v1'


def _deny():
    raise ValueError('ANALYSIS_CONVERSATION_FRAME_INVALID') from None


def _unique(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            _deny()
        record[key] = value
    return record


def _parse(frame, protocol, expected_request_id):
    if (type(frame) is not bytes or not 5 <= len(frame) <= _MAX_PAYLOAD + 4
            or int.from_bytes(frame[:4], 'big') != len(frame) - 4
            or type(expected_request_id) is not str
            or re.fullmatch(r'[a-f0-9]{32}', expected_request_id) is None):
        _deny()
    try:
        record = json.loads(frame[4:].decode('utf-8'), object_pairs_hook=_unique,
                            parse_constant=lambda _: _deny())
    except (ValueError, RecursionError):
        _deny()
    if (type(record) is not dict or record.get('protocol') != protocol
            or record.get('request_id') != expected_request_id
            or any(type(value) is not str for value in record.values())):
        _deny()
    return record


def _check_message(message):
    if not message.strip():
        _deny()
    try:
        message.encode('utf-8')
    except UnicodeEncodeError:
        _deny()


def parse_analysis_request_frame(frame, *, expected_request_id):
    """Return an immutable request bound to a broker-assigned exchange ID."""
    record = _parse(frame, _REQUEST_PROTOCOL, expected_request_id)
    if set(record) != {'protocol', 'request_id', 'message'}:
        _deny()
    _check_message(record['message'])
    return MappingProxyType(record)


def parse_bound_analysis_request_frame(frame, *, expected_request_id,
                                       expected_frame_sha256):
    """Check a complete request against the broker's exact frame commitment.

    The commitment covers the length prefix and original JSON bytes.
    The caller supplies it from trusted exchange state after admission.
    """
    if (type(expected_frame_sha256) is not str
            or re.fullmatch(r'[a-f0-9]{64}', expected_frame_sha256) is None):
        _deny()
    record = parse_analysis_request_frame(frame, expected_request_id=expected_request_id)
    if not hmac.compare_digest(hashlib.sha256(frame).hexdigest(), expected_frame_sha256):
        _deny()
    return record


def parse_analysis_response_frame(frame, *, expected_request_id):
    """Validate response shape and correlation before broker content inspection."""
    record = _parse(frame, _RESPONSE_PROTOCOL, expected_request_id)
    fields = {'protocol', 'request_id', 'state'}
    if record.get('state') == 'completed' and set(record) == fields | {'message'}:
        _check_message(record['message'])
    elif not (record.get('state') == 'unavailable'
              and set(record) == fields | {'reason'}
              and record['reason'] in _REASONS):
        _deny()
    return MappingProxyType(record)


def _encode(record, validate):
    if any(type(value) is not str or len(value) > _MAX_PAYLOAD
           for value in record.values()):
        _deny()
    try:
        payload = json.dumps(record, ensure_ascii=False,
                             separators=(',', ':')).encode('utf-8')
    except UnicodeError:
        _deny()
    if len(payload) > _MAX_PAYLOAD:
        _deny()
    frame = len(payload).to_bytes(4, 'big') + payload
    validate(frame, expected_request_id=record['request_id'])
    return frame


def encode_analysis_request_frame(*, request_id, message):
    return _encode({'protocol': _REQUEST_PROTOCOL, 'request_id': request_id,
                    'message': message}, parse_analysis_request_frame)


def prepare_analysis_request_frame(*, request_id, message):
    """Return immutable frame bytes and their digest for broker admission.

    The broker must store the digest in its own exchange state and apply its
    independent admission checks before dispatching the bytes.
    """
    frame = encode_analysis_request_frame(request_id=request_id, message=message)
    return frame, hashlib.sha256(frame).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class AnalysisConversationExchange:
    """Broker-owned request snapshot. Construction conveys no authority."""

    account_id: str
    session_id: str
    epoch_id: str
    request_id: str
    expires_ms: int
    frame: bytes
    frame_sha256: str

    def __post_init__(self):
        identities = (self.account_id, self.epoch_id)
        if (any(type(value) is not str
                or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', value) is None
                for value in identities)
                or type(self.session_id) is not str
                or re.fullmatch(r'[A-Za-z0-9._:-]{1,128}', self.session_id) is None
                or type(self.expires_ms) is not int
                or not 0 < self.expires_ms <= 9007199254740991):
            _deny()
        parse_bound_analysis_request_frame(
            self.frame, expected_request_id=self.request_id,
            expected_frame_sha256=self.frame_sha256)


def prepare_analysis_exchange(*, account_id, session_id, epoch_id, request_id,
                              expires_ms, message):
    """Prepare a request snapshot using scope supplied by the trusted broker."""
    frame, frame_sha256 = prepare_analysis_request_frame(
        request_id=request_id, message=message)
    return AnalysisConversationExchange(
        account_id=account_id, session_id=session_id, epoch_id=epoch_id,
        request_id=request_id, expires_ms=expires_ms, frame=frame,
        frame_sha256=frame_sha256)


def encode_analysis_completed_frame(*, request_id, message):
    return _encode({'protocol': _RESPONSE_PROTOCOL, 'request_id': request_id,
                    'state': 'completed', 'message': message},
                   parse_analysis_response_frame)


def encode_analysis_unavailable_frame(*, request_id, reason):
    return _encode({'protocol': _RESPONSE_PROTOCOL, 'request_id': request_id,
                    'state': 'unavailable', 'reason': reason},
                   parse_analysis_response_frame)


def analysis_inspection_subject(exchange, *, message):
    """Bind inspection to the broker scope, exact request, and reply text.

    This digest identifies what must be inspected. The broker still needs a
    current decision from the independent inspector for this subject.
    """
    if type(exchange) is not AnalysisConversationExchange:
        _deny()
    reply = encode_analysis_completed_frame(
        request_id=exchange.request_id, message=message)
    digest = hashlib.sha256(b'imortal-analysis-inspection-subject-v1\x00')
    for field in (exchange.account_id, exchange.session_id, exchange.epoch_id,
                  str(exchange.expires_ms), exchange.frame_sha256):
        value = field.encode('ascii')
        digest.update(len(value).to_bytes(4, 'big'))
        digest.update(value)
    digest.update(reply)
    return digest.hexdigest()


def require_analysis_inspection_acceptance(wire, *, exchange, message, now_ms):
    """Validate a decision from an already authenticated inspection channel."""
    subject = analysis_inspection_subject(exchange, message=message)
    if (type(wire) is not bytes or not 1 <= len(wire) <= 512
            or type(now_ms) is not int or not 0 <= now_ms < exchange.expires_ms):
        _deny()
    try:
        decision = json.loads(wire.decode('utf-8'), object_pairs_hook=_unique,
                              parse_constant=lambda _: _deny())
    except (ValueError, RecursionError):
        _deny()
    if (type(decision) is not dict
            or set(decision) != {'protocol', 'subject', 'accepted', 'expires_ms'}
            or decision['protocol'] != 'imortal-analysis-inspection-decision-v1'
            or type(decision['subject']) is not str
            or re.fullmatch(r'[a-f0-9]{64}', decision['subject']) is None
            or not hmac.compare_digest(decision['subject'], subject)
            or decision['accepted'] is not True
            or type(decision['expires_ms']) is not int
            or not now_ms < decision['expires_ms'] <= exchange.expires_ms):
        _deny()
    return decision['expires_ms']


class AnalysisConversationFrameBuffer:
    """Collect one frame from an owned stream. Only the supervisor marks EOF."""

    __slots__ = ('_buffer', '_frame_size', '_closed')

    def __init__(self):
        self._buffer = bytearray()
        self._frame_size = None
        self._closed = False

    def next_read_size(self):
        """Bound the next supervisor read, including a trailing-byte probe."""
        if self._closed:
            _deny()
        if self._frame_size is None:
            return 4 - len(self._buffer)
        remaining = self._frame_size - len(self._buffer)
        return min(4096, remaining) if remaining else 1

    def feed(self, chunk):
        if (self._closed or type(chunk) is not bytes or not chunk
                or len(chunk) > _MAX_PAYLOAD + 4 - len(self._buffer)):
            self.close()
            _deny()
        self._buffer.extend(chunk)
        if self._frame_size is None and len(self._buffer) >= 4:
            payload_size = int.from_bytes(self._buffer[:4], 'big')
            if not 1 <= payload_size <= _MAX_PAYLOAD:
                self.close()
                _deny()
            self._frame_size = payload_size + 4
        if self._frame_size is not None and len(self._buffer) > self._frame_size:
            self.close()
            _deny()

    def finish_at_eof(self):
        if self._closed or len(self._buffer) != self._frame_size:
            self.close()
            _deny()
        frame = bytes(self._buffer)
        self.close()
        return frame

    def close(self):
        """Discard any retained bytes when the owned exchange ends."""
        self._closed = True
        self._buffer.clear()


class AnalysisConversationReply:
    """Collect and correlate a reply for one broker-owned exchange.

    The supervisor supplies bytes and EOF from the owned stream. The broker
    remains responsible for peer checks, currentness, and content inspection.
    """

    __slots__ = ('_request_id', '_buffer', '_owner')

    def __init__(self, exchange):
        if type(exchange) is not AnalysisConversationExchange:
            _deny()
        self._request_id = exchange.request_id
        self._buffer = AnalysisConversationFrameBuffer()
        self._owner = current_thread()

    def _require_owner(self):
        if current_thread() is not self._owner:
            _deny()

    def next_read_size(self):
        self._require_owner()
        return self._buffer.next_read_size()

    def feed(self, chunk):
        self._require_owner()
        self._buffer.feed(chunk)

    def finish_at_eof(self):
        self._require_owner()
        return parse_analysis_response_frame(
            self._buffer.finish_at_eof(), expected_request_id=self._request_id)

    def close(self):
        self._require_owner()
        self._buffer.close()


class OutstandingAnalysisExchange:
    """One outstanding request for a broker-owned worker slot.

    Create and use this registry on the same supervisor thread. The broker
    verifies live peer and session authority separately before each effect.
    A retired registry is terminal. A new slot requires confirmed cleanup.
    """

    __slots__ = ('_exchange', '_reply', '_state', '_owner', '_last_now_ms',
                 '_request_taken', '_decoded_message', '_inspection_expires_ms',
                 '_inspection_pending')

    def __init__(self, exchange):
        if type(exchange) is not AnalysisConversationExchange:
            _deny()
        self._exchange = exchange
        self._reply = None
        self._state = 'pending'
        self._owner = current_thread()
        self._last_now_ms = 0
        self._request_taken = False
        self._decoded_message = None
        self._inspection_expires_ms = None
        self._inspection_pending = False

    def _require_owner(self):
        if current_thread() is not self._owner:
            _deny()

    def _require_current(self, exchange, now_ms):
        self._require_owner()
        if exchange is not self._exchange or self._state == 'retired':
            _deny()
        if (type(now_ms) is not int
                or not self._last_now_ms <= now_ms < exchange.expires_ms):
            self.retire()
            _deny()
        self._last_now_ms = now_ms

    def claim(self, exchange, *, now_ms):
        """Claim the recorded instance and create its sole reply collector."""
        self._require_current(exchange, now_ms)
        if self._state != 'pending':
            _deny()
        self._reply = AnalysisConversationReply(exchange)
        self._state = 'claimed'

    def require_claimed(self, exchange, *, now_ms):
        """Check the claimed instance and expiry at a broker effect boundary."""
        self._require_current(exchange, now_ms)
        if self._state != 'claimed':
            _deny()

    def take_request_frame(self, exchange, *, now_ms):
        """Hand the committed bytes to the trusted transport exactly once."""
        self.require_claimed(exchange, now_ms=now_ms)
        if self._request_taken:
            _deny()
        self._request_taken = True
        return exchange.frame

    def confirm_request_delivery(self, exchange, *, now_ms):
        """Record the trusted transport's completed write and close."""
        self.require_claimed(exchange, now_ms=now_ms)
        if not self._request_taken:
            _deny()
        self._state = 'request_delivered'

    def _require_reply_transport(self, exchange, now_ms):
        self._require_current(exchange, now_ms)
        if self._state != 'request_delivered':
            _deny()

    def finish_reply_at_eof(self, exchange, *, now_ms):
        """Decode for broker inspection after native EOF and a current scope check."""
        self._require_reply_transport(exchange, now_ms)
        try:
            record = self._reply.finish_at_eof()
        except ValueError:
            self.retire()
            raise
        self._reply = None
        self._decoded_message = record.get('message')
        self._state = 'reply_decoded'
        return record

    def require_reply_current(self, exchange, *, now_ms):
        """Check the decoded exchange's expiry around broker inspection."""
        self._require_current(exchange, now_ms)
        if self._state != 'reply_decoded':
            _deny()

    def prepare_reply_inspection(self, exchange, *, now_ms):
        """Return the adapter inputs for an authenticated broker bridge."""
        self.require_reply_current(exchange, now_ms=now_ms)
        message = self._decoded_message
        if message is None:
            _deny()
        if self._inspection_expires_ms is not None and now_ms >= self._inspection_expires_ms:
            self.retire()
            _deny()
        return MappingProxyType({
            'account_id': exchange.account_id,
            'session_id': exchange.session_id,
            'subject': analysis_inspection_subject(exchange, message=message),
            'message': message,
            'exchange_expiry': exchange.expires_ms,
        })

    def prepare_reply_inspection_wire(self, exchange, *, now_ms):
        """Encode the retained reply for an authenticated byte transport."""
        fields = self.prepare_reply_inspection(exchange, now_ms=now_ms)
        wire = json.dumps(dict(fields), ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        if len(wire) > _MAX_PAYLOAD:
            _deny()
        return wire

    def begin_reply_inspection(self, exchange):
        """Reserve the inspection port before any asynchronous broker call."""
        self._require_owner()
        if (exchange is not self._exchange or self._state != 'reply_decoded'
                or self._inspection_pending or self._decoded_message is None):
            _deny()
        self._inspection_pending = True

    def end_reply_inspection(self):
        self._require_owner()
        self._inspection_pending = False

    def check_reply_inspection(self, exchange, decision_wire, *, now_ms):
        """Check an authenticated decision against the reply retained at EOF."""
        self.require_reply_current(exchange, now_ms=now_ms)
        if self._decoded_message is None:
            _deny()
        if self._inspection_expires_ms is not None and now_ms >= self._inspection_expires_ms:
            self.retire()
            _deny()
        try:
            expiry = require_analysis_inspection_acceptance(
                decision_wire, exchange=exchange,
                message=self._decoded_message, now_ms=now_ms)
        except ValueError:
            self.retire()
            raise
        if self._inspection_expires_ms is None:
            self._inspection_expires_ms = expiry
        else:
            self._inspection_expires_ms = min(self._inspection_expires_ms, expiry)

    def require_inspected_reply_current(self, exchange, *, now_ms):
        self.require_reply_current(exchange, now_ms=now_ms)
        if self._inspection_expires_ms is None or now_ms >= self._inspection_expires_ms:
            self.retire()
            _deny()

    async def release_inspected_reply(self, exchange, *, require_current,
                                      retire_worker, deadline):
        """Consume a completed reply after the trusted owner confirms retirement."""
        if type(deadline) not in (int, float) or not math.isfinite(deadline):
            _deny()
        loop = asyncio.get_running_loop()
        self.begin_reply_inspection(exchange)
        try:
            async with asyncio.timeout_at(deadline):
                if loop.time() >= deadline:
                    _deny()
                now_ms = await require_current(exchange)
                if loop.time() >= deadline:
                    _deny()
                self.require_inspected_reply_current(exchange, now_ms=now_ms)
                if await retire_worker(exchange) is not True or loop.time() >= deadline:
                    _deny()
                now_ms = await require_current(exchange)
                if loop.time() >= deadline:
                    _deny()
                self.require_inspected_reply_current(exchange, now_ms=now_ms)
                return self._decoded_message
        finally:
            self.retire()

    def next_reply_read_size(self, exchange, *, now_ms):
        self._require_reply_transport(exchange, now_ms)
        return self._reply.next_read_size()

    def feed_reply(self, exchange, chunk, *, now_ms):
        self._require_reply_transport(exchange, now_ms)
        try:
            self._reply.feed(chunk)
        except ValueError:
            self.retire()
            raise

    def revoke(self, exchange):
        """Apply a trusted broker revocation to the exact outstanding exchange."""
        self._require_owner()
        if self._state == 'retired' or exchange is not self._exchange:
            _deny()
        self.retire()

    def retire(self):
        """Permanently invalidate this slot's outstanding request."""
        self._require_owner()
        self._state = 'retired'
        self._exchange = None
        self._decoded_message = None
        self._inspection_expires_ms = None
        if self._reply is not None:
            self._reply.close()
            self._reply = None
