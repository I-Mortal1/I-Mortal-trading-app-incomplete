"""I_Mortal unselected bounded verifier bytes; no process or trust authority.

Channels are payload=0, machine status=1, stderr=2. The supervisor must enforce
bounded OS reads, child identity/deadline, EOF and cleanup, then seal the exact
payload snapshot. This object cannot establish which process supplied bytes.
Never pass credentials, operative policy or signing material to this collector.
"""

READ_CHUNK_BYTES = 4096
MAX_CHANNEL_BYTES = (512 * 1024, 32768, 32768)


class VerifierOutputDenied(ValueError):
    pass


class VerifierOutputCollector:
    """Single-owner three-stream retention; completion is not verification."""

    __slots__ = ('_limits', '_aggregate_limit', '_buffers', '_closed', '_total', '_retired')

    def __init__(self, *, payload_limit, status_limit, error_limit, aggregate_limit):
        limits = (payload_limit, status_limit, error_limit)
        if (any(type(value) is not int or not 1 <= value <= cap
                for value, cap in zip(limits, MAX_CHANNEL_BYTES))
                or type(aggregate_limit) is not int
                or not 1 <= aggregate_limit <= sum(limits)):
            raise VerifierOutputDenied('REPOSITORY_VERIFIER_OUTPUT_DENIED')
        self._limits = limits
        self._aggregate_limit = aggregate_limit
        self._buffers = [bytearray(), bytearray(), bytearray()]
        self._closed = [False, False, False]
        self._total = 0
        self._retired = False

    def _deny(self):
        self._retired = True
        for buffer in self._buffers:
            buffer.clear()
        self._total = 0
        raise VerifierOutputDenied('REPOSITORY_VERIFIER_OUTPUT_DENIED')

    def _channel(self, channel):
        if self._retired or type(channel) is not int or not 0 <= channel <= 2:
            self._deny()
        return channel

    def feed(self, channel, chunk):
        channel = VerifierOutputCollector._channel(self, channel)
        if (self._closed[channel] or type(chunk) is not bytes
                or not 1 <= len(chunk) <= READ_CHUNK_BYTES
                or len(chunk) > self._limits[channel] - len(self._buffers[channel])
                or len(chunk) > self._aggregate_limit - self._total):
            VerifierOutputCollector._deny(self)
        self._buffers[channel].extend(chunk)
        self._total += len(chunk)

    def eof(self, channel):
        channel = VerifierOutputCollector._channel(self, channel)
        if self._closed[channel]:
            VerifierOutputCollector._deny(self)
        self._closed[channel] = True

    def abort(self):
        """Discard retained public bytes on owner timeout/cleanup failure."""
        self._retired = True
        for buffer in self._buffers:
            buffer.clear()
        self._total = 0

    def finish(self):
        if self._retired or not all(self._closed) or not self._buffers[0] or not self._buffers[1]:
            VerifierOutputCollector._deny(self)
        # Immutable bytes, not an authorization capability. Status may be invalid,
        # errors may be present, and the child may have failed: owner must decide.
        result = tuple(bytes(buffer) for buffer in self._buffers)
        VerifierOutputCollector.abort(self)
        return result
