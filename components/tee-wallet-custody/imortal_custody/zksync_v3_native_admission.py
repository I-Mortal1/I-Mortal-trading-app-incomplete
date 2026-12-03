"""Verify independent native review admission receipts. No issuer or host selection."""

import math
import re
import secrets
from threading import Lock
from time import monotonic

from .common import CustodyDenied, hex_digest, snapshot_public_json
from .native_tls_handoff import NativeTlsHandoff
from .root_receipt import RootReceiptVerifier
from .zksync_v3_quote_authority import _same_method

_ERROR = 'SIGNED_ZKSYNC_NATIVE_REVIEW_ADMISSION_REQUIRED'
_PROTOCOL = 'imortal-zksync-v3-native-review-admission-v1'
_TIMING_FIELDS = {'committed_at', 'expires_at', 'grant_revision'}
_MAX_ADMISSION_SECONDS = 15


def _nonzero_digest(value):
    if type(value) is not str or hex_digest(value) == '0' * 64:
        raise ValueError()
    return value


def _read_receipt(receipt, expected, *, started, now, minimum_revision):
    if type(receipt) is not dict or len(receipt) != 2:
        raise ValueError()
    receipt = receipt.copy()
    if (any(type(key) is not str for key in receipt) or set(receipt) != {'payload', 'signature'}
            or type(receipt['signature']) is not str
            or re.fullmatch(r'[A-Za-z0-9_-]{86}', receipt['signature']) is None
            or type(receipt['payload']) is not dict
            or len(receipt['payload']) != len(expected) + len(_TIMING_FIELDS)):
        raise ValueError()
    payload = receipt['payload'].copy()
    if (any(type(key) is not str for key in payload) or set(payload) != set(expected) | _TIMING_FIELDS
            or any(type(payload[key]) is not str or payload[key] != value for key, value in expected.items())
            or any(type(payload[key]) is not int for key in _TIMING_FIELDS)
            or not minimum_revision <= payload['grant_revision'] < 2**63
            or not started <= payload['committed_at'] <= now < payload['expires_at']
            <= started + _MAX_ADMISSION_SECONDS):
        raise ValueError()
    return {'payload': payload, 'signature': receipt['signature']}


class ZksyncV3NativeReviewAdmission:
    """Provide the native dispatcher's authorization callback from an admitted issuer."""

    def __init__(self, *, channel, channel_binding, verifier, fetch_receipt, clock, minimum_revision):
        try:
            if (type(channel) is not NativeTlsHandoff or type(verifier) is not RootReceiptVerifier
                    or not callable(fetch_receipt) or not callable(clock)
                    or type(minimum_revision) is not int or not 1 <= minimum_revision < 2**63):
                raise ValueError()
            self._channel = channel
            self._binding = _nonzero_digest(channel_binding)
            self._verifier = verifier
            self._fetch = fetch_receipt
            self._clock = clock
            self._monotonic = monotonic
            self._pins = (channel, self._binding, verifier, fetch_receipt, clock, verifier.verify, self._monotonic)
            self._revision = minimum_revision
            self._last_time, self._last_tick = -1, -1.0
            self._busy = Lock()
        except Exception:
            raise CustodyDenied(_ERROR) from None

    def _check(self):
        channel, binding, verifier, fetch, clock, verify, tick = self._pins
        if (self._channel is not channel or self._binding != binding or self._verifier is not verifier
                or self._fetch is not fetch or self._clock is not clock or self._monotonic is not tick
                or not _same_method(verifier.verify, verify)):
            raise ValueError()

    def _time(self):
        now = self._clock()
        self._check()
        tick = self._monotonic()
        self._check()
        if (type(now) is not int or not max(0, self._last_time) <= now < 2**63 - _MAX_ADMISSION_SECONDS
                or type(tick) is not float or not math.isfinite(tick) or not max(0.0, self._last_tick) <= tick):
            raise ValueError()
        self._last_time, self._last_tick = now, tick
        return now, tick

    def require_binding(self, channel, channel_binding):
        self._check()
        if channel is not self._channel or _nonzero_digest(channel_binding) != self._binding:
            raise CustodyDenied(_ERROR)

    def authorize(self, channel, access_digest):
        if not self._busy.acquire(blocking=False):
            raise CustodyDenied(_ERROR)
        try:
            self._check()
            if channel is not self._channel:
                raise ValueError()
            started, started_tick = self._time()

            def current_time():
                now, tick = self._time()
                if max(now - started, tick - started_tick) >= _MAX_ADMISSION_SECONDS:
                    raise ValueError()
                return now

            info = NativeTlsHandoff.channel_info(channel)
            self._check()
            expected = {'protocol': _PROTOCOL, 'channel_binding': self._binding,
                        'channel_info_digest': _nonzero_digest(info['info_digest']),
                        'access_digest': _nonzero_digest(access_digest), 'nonce': secrets.token_hex(32)}
            current_time()
            response = self._fetch(expected.copy(), deadline=started_tick + _MAX_ADMISSION_SECONDS)
            self._check()
            now = current_time()
            receipt = _read_receipt(response, expected, started=started, now=now,
                                    minimum_revision=self._revision)
            verified = snapshot_public_json(self._pins[5](receipt, expected, now=now, issued_at=started))
            self._check()
            if verified != receipt['payload']:
                raise ValueError()
            self._revision = verified['grant_revision']
            if NativeTlsHandoff.channel_info(channel) != info or current_time() >= verified['expires_at']:
                raise ValueError()
            self._check()
            return True
        except Exception:
            raise CustodyDenied(_ERROR) from None
        finally:
            self._busy.release()
