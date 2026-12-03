"""I_Mortal fixed native journal channel candidate; no database implementation.

Only accepted trusted native composition may install the peer/currentness/channel
ports and store-epoch pin. No SQL, connection string, credentials, filesystem,
network or signing port is exposed here or to a model. A committed flag is not
proof unless the independently admitted native service owns its provenance.
"""
import asyncio
from inspect import iscoroutinefunction
import hashlib
import json
import math
import re
import secrets
import time

from market_admission import MarketReservationReceipt
from market_dispatch import MarketAdmission


def _deny():
    raise ValueError('PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN') from None


def _encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('ascii')


class MarketJournalChannel:
    """Two fixed operations; native peer/database implementations still absent.

    current(peer, admission, operation, store_epoch) checks operation-specific
    current authority. Outcome cleanup must not confer fetch authority.
    exchange_once(peer, exact_operation_bytes) must return only after durable
    commit acknowledgment, bound to an enrolled store epoch. No retries/fallback.
    """
    def __init__(self, *, exchange_once, current, store_epoch,
                 wall_ms=lambda: time.time_ns() // 1_000_000, monotonic=time.monotonic):
        if (not iscoroutinefunction(exchange_once) or not iscoroutinefunction(current)
                or type(store_epoch) is not str or re.fullmatch(r'[a-f0-9]{64}', store_epoch) is None
                or store_epoch == '0' * 64
                or not callable(wall_ms) or not callable(monotonic)):
            _deny()
        self._exchange, self._current, self._epoch = exchange_once, current, store_epoch
        self._wall, self._tick, self._pending = wall_ms, monotonic, set()

    def __repr__(self):
        return '<I_Mortal fixed native market journal channel; redacted>'

    def _fields(self, grant, reservation_id):
        if (type(grant) is not MarketAdmission
                or any(type(v) is not str or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', v) is None
                    for v in (grant.account_id, grant.epoch_id, grant.catalog_id))
                or type(grant.request_id) is not str or re.fullmatch(r'[a-f0-9]{32}', grant.request_id) is None
                or type(grant.request_sha256) is not str or re.fullmatch(r'[a-f0-9]{64}', grant.request_sha256) is None
                or type(reservation_id) is not str or re.fullmatch(r'[a-f0-9]{32}', reservation_id) is None
                or type(grant.expires_ms) is not int or not 0 < grant.expires_ms <= 9007199254740991):
            _deny()
        ref = lambda domain, value: hashlib.sha256(domain + b'\0' + value.encode('ascii')).hexdigest()
        return dict(account_ref=ref(b'imortal-market-account-v1', grant.account_id),
                    epoch_ref=ref(b'imortal-market-epoch-v1', grant.epoch_id),
                    catalog_ref=ref(b'imortal-market-catalog-v1', grant.catalog_id),
                    request_id=grant.request_id, request_digest=grant.request_sha256,
                    reservation_id=reservation_id, expires_ms=grant.expires_ms)

    async def _call(self, peer, grant, operation, fields):
        task, active = None, True
        try:
            if len(self._pending) >= 32:
                _deny()
            start, tick = self._wall(), self._tick()
            last, last_tick = start, tick

            def live():
                nonlocal last, last_tick
                wall, elapsed = self._wall(), self._tick()
                if (not active or type(start) is not int or start < 0 or type(wall) is not int
                        or wall < last or wall - start >= 5000
                        or type(tick) not in (int, float) or not math.isfinite(tick) or tick < 0
                        or type(elapsed) not in (int, float) or not math.isfinite(elapsed)
                        or elapsed < last_tick or elapsed - tick >= 5
                        or operation == 'reserve' and not wall < grant.expires_ms <= start + 5000):
                    _deny()
                last, last_tick = wall, elapsed

            packet = dict(protocol='imortal-market-journal-operation-v1', operation=operation,
                          command_id=secrets.token_hex(16), store_epoch=self._epoch, **fields)
            wire = _encode(packet)
            digest = hashlib.sha256(wire).hexdigest()

            async def work():
                live()
                if await self._current(peer, grant, operation, self._epoch) is not True:
                    _deny()
                live()
                raw = await self._exchange(peer, wire)
                live()
                if type(raw) is not bytes or not 1 <= len(raw) <= 2048:
                    _deny()
                reply = json.loads(raw.decode('utf-8', errors='strict'))
                if (type(reply) is not dict or _encode(reply) != raw
                        or set(reply) != {'protocol', 'operation_digest', 'store_epoch', 'committed', 'affected', 'reservation_id'}
                        or reply['protocol'] != 'imortal-market-journal-result-v1'
                        or reply['operation_digest'] != digest or reply['store_epoch'] != self._epoch
                        or reply['committed'] is not True or type(reply['affected']) is not int or reply['affected'] != 1
                        or reply['reservation_id'] != fields['reservation_id']):
                    _deny()
                if await self._current(peer, grant, operation, self._epoch) is not True:
                    _deny()
                live()
                return True

            live()
            task = asyncio.create_task(work())
            self._pending.add(task)

            def settled(done):
                self._pending.discard(done)
                if not done.cancelled():
                    done.exception()

            task.add_done_callback(settled)
            done, _ = await asyncio.wait((task,), timeout=5)
            if task not in done:
                _deny()
            result = task.result()
            live()
            return result
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            active = False
            if task is not None and not task.done():
                task.cancel()

    async def reserve(self, peer, grant):
        reservation_id = secrets.token_hex(16)  # Public ID, not a private/signing key.
        fields = self._fields(grant, reservation_id)
        await self._call(peer, grant, 'reserve', fields)
        return MarketReservationReceipt(grant.account_id, grant.epoch_id, grant.catalog_id,
            grant.request_id, grant.request_sha256, grant.expires_ms, reservation_id)

    async def record_outcome(self, peer, grant, receipt, outcome):
        if (type(receipt) is not MarketReservationReceipt or type(outcome) is not str
                or outcome not in ('observed', 'uncertain')
                or type(grant) is not MarketAdmission
                or any(type(getattr(receipt, name)) is not type(getattr(grant, name))
                    or getattr(receipt, name) != getattr(grant, name) for name in
                    ('account_id', 'epoch_id', 'catalog_id', 'request_id', 'request_sha256', 'expires_ms'))):
            _deny()
        fields = self._fields(grant, receipt.reservation_id)
        fields['outcome'] = outcome
        return await self._call(peer, grant, 'record-outcome', fields)
