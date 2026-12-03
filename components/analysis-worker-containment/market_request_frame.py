"""I_Mortal public one-record request framing; validation only, never authority.

Trusted supervisor candidate, not installed in the worker. The admitted sender
must close its one-request pipe; nothing is returned before EOF validation.
No descriptor/IO/auth/signing ports. A frame is not peer or replay admission.
All five clients/browser require the same future native contract; none enabled.
"""
import re
from market_request import parse_market_request, parse_market_response

_MAX = 2048
_ERROR = 'PUBLIC_MARKET_REQUEST_FRAME_INVALID'


def encode_market_request_frame(wire):
    try:
        parse_market_request(wire)
        return len(wire).to_bytes(4, 'big') + wire
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise ValueError(_ERROR) from None


class PublicMarketRequestFrame:
    """One owner, one bounded public request, one EOF; no transport implementation.

    feed() NEVER publishes a payload, including after a complete frame. finish()
    requires explicit EOF at the actual native pipe, validated by its supervisor.
    A model-supplied Boolean or callback cannot establish that EOF/peer identity.
    Native reader bounds, deadlines, retirement and durable admission are separate.
    """
    __slots__ = ('_buffer', '_expected', '_closed', '_limit', '_error')

    def __init__(self):
        self._buffer, self._expected, self._closed = bytearray(), None, False
        self._limit, self._error = _MAX, _ERROR

    def __repr__(self):
        return '<I_Mortal public request frame; payload omitted>'

    def close(self):
        self._closed = True
        self._buffer[:] = b'\0' * len(self._buffer)
        self._buffer.clear()
        self._expected = None

    def _invalid(self):
        self.close()
        raise ValueError(self._error) from None

    def feed(self, chunk):
        if (self._closed or type(chunk) is not bytes or not chunk
                or len(chunk) > self._limit + 4
                or len(self._buffer) + len(chunk) > self._limit + 4):
            self._invalid()
        self._buffer.extend(chunk)
        if self._expected is None and len(self._buffer) >= 4:
            self._expected = int.from_bytes(self._buffer[:4], 'big')
            if not 1 <= self._expected <= self._limit:
                self._invalid()
        if self._expected is not None and len(self._buffer) > self._expected + 4:
            self._invalid()
        return None

    def finish(self):
        if (self._closed or self._expected is None
                or len(self._buffer) != self._expected + 4):
            self._invalid()
        try:
            wire = bytes(self._buffer[4:])
            parse_market_request(wire)
        except (ValueError, TypeError, OverflowError, RecursionError):
            self._invalid()
        self.close()
        return wire


_RESPONSE_ERROR = 'PUBLIC_MARKET_RESPONSE_FRAME_INVALID'


def encode_market_response_frame(wire, request_wire, *, expected_snapshot_id=None):
    try:
        parse_market_response(wire, request_wire,
                              expected_snapshot_id=expected_snapshot_id)
        return len(wire).to_bytes(4, 'big') + wire
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise ValueError(_RESPONSE_ERROR) from None


class PublicMarketResponseFrame(PublicMarketRequestFrame):
    """One public response bound to exact validated request bytes and snapshot.

    Request/snapshot come from the admitted supervisor's pending operation, not
    from the response. No peer/epoch/replay authority or transport is provided.
    Worker never receives this object or its trusted admission context.
    """
    __slots__ = ('_request_wire', '_snapshot')

    def __init__(self, request_wire, *, expected_snapshot_id=None):
        super().__init__()
        self._limit, self._error = 65536, _RESPONSE_ERROR
        self._request_wire, self._snapshot = None, None
        try:
            request = parse_market_request(request_wire)
            if (expected_snapshot_id is not None and
                    (type(expected_snapshot_id) is not str
                     or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', expected_snapshot_id, re.ASCII) is None)
                    or bool(request['page_token']) != (expected_snapshot_id is not None)):
                self._invalid()
            self._request_wire, self._snapshot = request_wire, expected_snapshot_id
        except (ValueError, TypeError, OverflowError, RecursionError):
            self._invalid()

    def __repr__(self):
        return '<I_Mortal public response frame; binding/payload omitted>'

    def close(self):
        super().close()
        self._request_wire = self._snapshot = None

    def finish(self):
        if (self._closed or self._expected is None
                or len(self._buffer) != self._expected + 4):
            self._invalid()
        try:
            wire = bytes(self._buffer[4:])
            parse_market_response(wire, self._request_wire,
                                  expected_snapshot_id=self._snapshot)
        except (ValueError, TypeError, OverflowError, RecursionError):
            self._invalid()
        self.close()
        return wire
