"""I_Mortal native public-market admission orchestration candidate.

No native identity authority or durable store is implemented here. Three exact
trusted native ports are mandatory; there is no local replay fallback. Reserve
must atomically burn (account_id, request_id) across catalogs, epochs, processes
and restarts, retaining the digest/scope/outcome. Never roll it back after denial.
Do not install this gate or its ports in a model process.
"""
import asyncio
from inspect import iscoroutinefunction
from dataclasses import dataclass
import hashlib
import math
import re
import time

from market_dispatch import MarketAdmission
from market_request import parse_market_request


def _deny():
    raise ValueError('PUBLIC_MARKET_BROKER_REQUIRED') from None


@dataclass(frozen=True, slots=True, repr=False)
class MarketReservationReceipt:
    account_id: str
    epoch_id: str
    catalog_id: str
    request_id: str
    request_sha256: str
    expires_ms: int
    reservation_id: str


class MarketAdmissionGate:
    """Single-event-loop native-port adapter, not a journal or authenticator.

    resolve(peer, wire) independently authenticates the peer and approved catalog,
    returning exact MarketAdmission. current(peer, admission) rechecks independent
    current identity/epoch/revocation. reserve(peer, admission) atomically reserves
    durable account/request uniqueness and returns its exact typed receipt.
    Native acceptance, quotas, timeouts and termination remain external.
    """
    def __init__(self, *, resolve, current, reserve,
                 wall_ms=lambda: time.time_ns() // 1_000_000, monotonic=time.monotonic):
        if not all(iscoroutinefunction(p) for p in (resolve, current, reserve)):
            _deny()
        if not callable(wall_ms) or not callable(monotonic):
            _deny()
        self._resolve, self._native_current, self._reserve = resolve, current, reserve
        self._wall, self._tick = wall_ms, monotonic
        self._last, self._last_tick, self._pending, self._closed = -1, -1, 0, False
        self._records = {}
        self._admission_tasks, self._current_tasks = set(), set()

    def __repr__(self):
        return '<I_Mortal native market admission candidate; redacted>'

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._records.clear()
        # Request prompt retirement without releasing capacity early. Native
        # callbacks may suppress cancellation; their existing settlement hooks
        # retain the slots, and _observe prevents late work gaining authority.
        # Do not cancel this task when close is reached from its own _observe.
        try:
            owner = asyncio.current_task()
        except RuntimeError:
            owner = None
        for task in tuple(self._admission_tasks | self._current_tasks):
            if task is not owner and not task.done() and not task.cancelling():
                task.cancel()

    def _observe(self):
        try:
            wall, tick = self._wall(), self._tick()
            if (self._closed or type(wall) is not int or wall < 0 or wall < self._last
                    or type(tick) not in (int, float) or not math.isfinite(tick)
                    or tick < 0 or tick < self._last_tick):
                _deny()
            self._last, self._last_tick = wall, tick
            for key, (_, grant, _, end_tick) in tuple(self._records.items()):
                if wall >= grant.expires_ms or tick >= end_tick:
                    self._records.pop(key)
            return wall, tick
        except Exception:
            self.close()
            _deny()

    async def admit(self, peer, wire):
        task, active, issued, published, owned = None, True, None, False, False
        admitted_expiry = None
        try:
            request = parse_market_request(wire)
            start, tick = self._observe()
            if len(self._records) + self._pending >= 32:
                _deny()
            self._pending += 1
            owned = True

            def live():
                if not active:
                    _deny()
                now, elapsed = self._observe()
                if now-start >= 5000 or elapsed-tick >= 5:
                    _deny()
                if admitted_expiry is not None and (now >= admitted_expiry
                        or elapsed-tick >= (admitted_expiry-start)/1000):
                    _deny()
                return now, elapsed

            async def work():
                nonlocal admitted_expiry, issued
                live()
                grant = await self._resolve(peer, wire)
                now, _ = live()
                if (type(grant) is not MarketAdmission
                        or any(type(v) is not str for v in (grant.account_id, grant.epoch_id,
                            grant.catalog_id, grant.request_id, grant.request_sha256))
                        or any(re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', v) is None
                            for v in (grant.account_id, grant.epoch_id))
                        or grant.catalog_id != request['catalog_id'] or grant.request_id != request['request_id']
                        or grant.request_sha256 != hashlib.sha256(wire).hexdigest()
                        or type(grant.expires_ms) is not int or not now < grant.expires_ms <= start + 5000
                        or bool(request['page_token']) != (grant.snapshot_id is not None)
                        or grant.snapshot_id is not None and (type(grant.snapshot_id) is not str
                            or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', grant.snapshot_id) is None)):
                    _deny()
                admitted_expiry = grant.expires_ms
                if await self._native_current(peer, grant) is not True:
                    _deny()
                now, elapsed = live()
                if now >= grant.expires_ms or elapsed - tick >= (grant.expires_ms - start) / 1000:
                    _deny()
                receipt = await self._reserve(peer, grant)
                live()
                if (type(receipt) is not MarketReservationReceipt
                        or any(type(getattr(receipt, field)) is not str for field in
                            ('account_id', 'epoch_id', 'catalog_id', 'request_id', 'request_sha256', 'reservation_id'))
                        or type(receipt.expires_ms) is not int
                        or any(getattr(receipt, field) != getattr(grant, field) for field in
                            ('account_id', 'epoch_id', 'catalog_id', 'request_id', 'request_sha256', 'expires_ms'))
                        or re.fullmatch(r'[a-f0-9]{32}', receipt.reservation_id) is None):
                    _deny()
                if await self._native_current(peer, grant) is not True:
                    _deny()
                now, elapsed = live()
                end_tick = tick + (grant.expires_ms - start) / 1000
                if now >= grant.expires_ms or elapsed >= end_tick:
                    _deny()
                issued = (grant, (peer, grant, receipt, end_tick))
                self._records[id(grant)] = issued[1]
                return grant

            task = asyncio.create_task(work())
            self._admission_tasks.add(task)

            def settled(done):
                self._pending -= 1
                self._admission_tasks.discard(done)
                if not done.cancelled():
                    done.exception()

            task.add_done_callback(settled)
            done, _ = await asyncio.wait((task,), timeout=5)
            if task not in done:
                _deny()
            grant = task.result()
            live()
            if issued is None or self._records.get(id(grant)) is not issued[1]:
                _deny()
            published = True
            return grant
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            active = False
            if not published and issued is not None and self._records.get(id(issued[0])) is issued[1]:
                self._records.pop(id(issued[0]))
            if task is not None and not task.done():
                task.cancel()
            if owned and task is None:
                self._pending -= 1

    async def current(self, peer, grant):
        row, task, active = None, None, True

        def retire_owned():
            if (row is not None and self._records.get(id(grant)) is row
                    and row[0] is peer and row[1] is grant):
                self._records.pop(id(grant))

        try:
            now, tick = self._observe()
            row = self._records.get(id(grant))
            if (row is None or row[0] is not peer or row[1] is not grant
                    or len(self._current_tasks) >= 32):
                _deny()

            def live():
                if not active:
                    _deny()
                self._observe()
                if self._records.get(id(grant)) is not row:
                    _deny()

            async def work():
                live()
                if await self._native_current(peer, grant) is not True:
                    _deny()
                live()
                return True

            task = asyncio.create_task(work())
            self._current_tasks.add(task)

            def settled(done):
                self._current_tasks.discard(done)
                if not done.cancelled():
                    done.exception()

            task.add_done_callback(settled)
            remaining = min(5, (grant.expires_ms-now)/1000, row[3]-tick)
            done, _ = await asyncio.wait((task,), timeout=remaining)
            if task not in done:
                _deny()
            result = task.result()
            live()
            return result
        except asyncio.CancelledError:
            retire_owned()
            raise
        except Exception:
            # Foreign peers/clones cannot retire another owner's exact row.
            retire_owned()
            _deny()
        finally:
            active = False
            if task is not None and not task.done():
                task.cancel()
