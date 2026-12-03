"""I_Mortal bounded public receipt shape ONLY; never proof or signing authority.

Reference for the unbuilt native adapter. No decoder for recursive receipts,
private witnesses, credentials, callbacks, executable policy or trust settings.
Outer transport must bound frames before buffering. Native/crypto acceptance is
pending. Public byte shape cannot prove secrecy, freshness or authenticity.
"""
from dataclasses import dataclass
from .common import CustodyDenied

@dataclass(frozen=True, slots=True, repr=False)
class PublicReceiptWire:
    seal: bytes
    claim_digest: bytes
    journal: bytes

    def __repr__(self):
        return '<I_Mortal public receipt wire; not cryptographically verified>'

def parse_public_receipt_wire(raw):
    if type(raw) is not bytes or not 295 <= len(raw) <= 4390 or raw[:4] != b'IMZ1':
        raise CustodyDenied('ZK_PUBLIC_RECEIPT_WIRE_INVALID')
    length = int.from_bytes(raw[4:6], 'big')
    if not 1 <= length <= 4096 or len(raw) != 294 + length:
        raise CustodyDenied('ZK_PUBLIC_RECEIPT_WIRE_INVALID')
    return PublicReceiptWire(raw[6:262], raw[262:294], raw[294:])

class PublicReceiptFrameCollector:
    """Single-owner bounded public framing; NOT an authorization/replay guard.

    Transport must bound its own read allocations, deadlines, connection count
    and queue. This object retains at most 4390 public bytes; each nonempty feed
    consumes input, so an unfinished frame accepts at most 4390 feeds. Never
    share an instance between concurrent readers or resynchronize after errors.
    """
    __slots__ = ('_buffer', '_total', '_terminal')

    def __init__(self):
        self._buffer = bytearray()
        self._total = None
        self._terminal = False

    def __repr__(self):
        return '<I_Mortal bounded public frame collector; no authority>'

    def _deny(self):
        self._buffer.clear()
        self._terminal = True
        raise CustodyDenied('ZK_PUBLIC_RECEIPT_WIRE_INVALID')

    def feed(self, chunk):
        if self._terminal or type(chunk) is not bytes or not 1 <= len(chunk) <= 4390:
            self._deny()
        if len(self._buffer) + len(chunk) > 4390:
            self._deny()
        consumed = 0
        if len(self._buffer) < 6:
            consumed = min(6 - len(self._buffer), len(chunk))
            self._buffer.extend(chunk[:consumed])
            prefix = self._buffer[:min(4, len(self._buffer))]
            if not b'IMZ1'.startswith(prefix):
                self._deny()
            if len(self._buffer) == 6:
                length = int.from_bytes(self._buffer[4:6], 'big')
                if not 1 <= length <= 4096:
                    self._deny()
                self._total = 294 + length
        if self._total is not None and len(self._buffer) + len(chunk) - consumed > self._total:
            self._deny()
        self._buffer.extend(chunk[consumed:])

    def finish(self):
        if self._terminal or self._total is None or len(self._buffer) != self._total:
            self._deny()
        self._terminal = True
        try:
            return parse_public_receipt_wire(bytes(self._buffer))
        finally:
            self._buffer.clear()
