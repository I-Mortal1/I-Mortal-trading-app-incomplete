"""I_Mortal operator-only output collector; no process or application authority.

Unselected candidate. A supervisor must read each pipe in chunks no larger than
READ_CHUNK_BYTES, enforce its own monotonic deadline, and terminate/reap its
owned process tree on rejection. This collector alone is not containment.
Never use it to collect credentials, policy contents or signing material.
"""

READ_CHUNK_BYTES = 4096
MAX_STREAM_BYTES = 131072


class DiagnosticOutputDenied(RuntimeError):
    """Fixed public error without captured output."""


class BoundedDiagnosticOutput:
    """One owner, two byte streams, one shared hard retention budget.

    No decoding, callbacks, implicit conversions, file/network/process access,
    or automatic logging. Any malformed/oversized input permanently retires
    the collector and clears retained bytes. Successful output requires EOF on
    both streams. The caller remains responsible for bounding OS pipe buffers
    and every read operation; passing an already-unbounded buffer is too late.
    """

    __slots__ = ("_limit", "_total", "_buffers", "_closed", "_retired")

    def __init__(self, limit=32768):
        if type(limit) is not int or not 1 <= limit <= MAX_STREAM_BYTES:
            raise DiagnosticOutputDenied("DIAGNOSTIC_OUTPUT_DENIED")
        self._limit = limit
        self._total = 0
        self._buffers = [bytearray(), bytearray()]
        self._closed = [False, False]
        self._retired = False

    def _deny(self):
        self._retired = True
        self._buffers[0].clear()
        self._buffers[1].clear()
        self._total = 0
        raise DiagnosticOutputDenied("DIAGNOSTIC_OUTPUT_DENIED")

    def _stream(self, stream):
        if self._retired or type(stream) is not int or stream not in (0, 1):
            self._deny()
        return stream

    def feed(self, stream, chunk):
        stream = self._stream(stream)
        if (self._closed[stream] or type(chunk) is not bytes
                or not 1 <= len(chunk) <= READ_CHUNK_BYTES
                or len(chunk) > self._limit - self._total):
            self._deny()
        self._buffers[stream].extend(chunk)
        self._total += len(chunk)

    def eof(self, stream):
        stream = self._stream(stream)
        if self._closed[stream]:
            self._deny()
        self._closed[stream] = True

    def finish(self):
        if self._retired or not all(self._closed):
            self._deny()
        result = (bytes(self._buffers[0]), bytes(self._buffers[1]))
        self._retired = True
        self._buffers[0].clear()
        self._buffers[1].clear()
        self._total = 0
        return result
