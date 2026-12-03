"""I_Mortal trusted broker orchestration candidate, NOT native IPC admission.

No network, credentials, file, process or signing implementation lives here.
Trusted composition must install independently accepted native ports. In
particular fetch_page must enforce fixed provider operations, TLS/destination
pinning, no redirects and normalization before returning public response bytes.
Never install these callbacks in a model process or expose them as model tools.
"""
import asyncio
from inspect import iscoroutinefunction
from dataclasses import dataclass
import hashlib
import math
import re
import time

from market_request import parse_market_request, parse_market_response
from market_page_registry import MarketPagePublication


def _deny():
    raise ValueError('PUBLIC_MARKET_BROKER_REQUIRED') from None


@dataclass(frozen=True, slots=True)
class MarketAdmission:
    account_id: str
    catalog_id: str
    request_id: str
    request_sha256: str
    expires_ms: int
    snapshot_id: str | None
    epoch_id: str


class MarketDispatcher:
    """Trusted event-loop-owned candidate; never authenticates from wire fields.

    admit(peer, wire) must reserve a one-use native request and resolve account,
    approved catalog and pagination snapshot independently. current(peer, grant)
    must verify current peer/account/epoch/revocation. fetch_page receives no
    model-selected URL/header/cursor. These ports are NOT implemented here.
    Local capacity remains occupied until native work actually settles, even
    when the caller timed out/canceled. Native termination is still external.
    """
    def __init__(self, *, admit, current, fetch_page,
                 wall_ms=lambda: time.time_ns() // 1_000_000,
                 monotonic=time.monotonic):
        if not all(iscoroutinefunction(port) for port in (admit, current, fetch_page)):
            _deny()
        if not callable(wall_ms) or not callable(monotonic):
            _deny()
        self._admit, self._current, self._fetch = admit, current, fetch_page
        self._wall, self._tick, self._tasks = wall_ms, monotonic, set()
        self._closed = False

    def close(self):
        """I_Mortal retire local dispatch; native transport termination is separate."""
        if self._closed:
            return
        self._closed = True
        try:
            owner = asyncio.current_task()
        except RuntimeError:
            owner = None
        # Keep slots occupied until actual settlement, including callbacks that
        # suppress cancellation. live() prevents their late results publishing.
        for task in tuple(self._tasks):
            if task is not owner and not task.done() and not task.cancelling():
                task.cancel()

    async def dispatch(self, peer, wire):
        active, task, publication = True, None, None
        try:
            request = parse_market_request(wire)  # Before any native callback.
            if len(self._tasks) >= 32:
                _deny()
            start, tick = self._wall(), self._tick()
            deadline = asyncio.get_running_loop().time() + 5
            last, last_tick = start, tick
            admission = None

            def live():
                nonlocal last, last_tick
                wall, elapsed = self._wall(), self._tick()
                if (self._closed or not active or type(start) is not int or start < 0
                        or type(wall) is not int or wall < last or wall - start >= 5000
                        or type(tick) not in (int, float) or not math.isfinite(tick) or tick < 0
                        or type(elapsed) not in (int, float) or not math.isfinite(elapsed)
                        or elapsed < last_tick or elapsed - tick >= 5
                        or admission is not None and wall >= admission.expires_ms):
                    _deny()
                last, last_tick = wall, elapsed

            async def require_current():
                live()
                if admission is None:
                    _deny()
                accepted = await self._current(peer, admission)
                if accepted is not True:
                    _deny()
                live()
                return True

            async def work():
                nonlocal admission, publication
                live()
                grant = await self._admit(peer, wire)
                live()
                if (type(grant) is not MarketAdmission
                        or type(grant.account_id) is not str
                        or any(type(value) is not str for value in
                            (grant.catalog_id, grant.request_id, grant.request_sha256, grant.epoch_id))
                        or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', grant.account_id) is None
                        or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', grant.epoch_id) is None
                        or grant.catalog_id != request['catalog_id']
                        or grant.request_id != request['request_id']
                        or grant.request_sha256 != hashlib.sha256(wire).hexdigest()
                        or type(grant.expires_ms) is not int
                        or not last < grant.expires_ms <= start + 5000
                        or bool(request['page_token']) != (grant.snapshot_id is not None)
                        or grant.snapshot_id is not None and (type(grant.snapshot_id) is not str
                            or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', grant.snapshot_id) is None)):
                    _deny()
                admission = grant
                await require_current()
                # Native transport must call require_current before each effect,
                # not treat this Python callback or dataclass as authority itself.
                handed_off = False
                try:
                    result = await self._fetch(grant, wire, require_current)
                    if type(result) is MarketPagePublication:
                        publication = result
                        response = publication.response
                    else:
                        response = result
                    await require_current()
                    parse_market_response(response, wire, expected_snapshot_id=grant.snapshot_id)
                    live()
                    handed_off = True
                    return response  # Staged handle stays broker-local.
                finally:
                    if not handed_off and publication is not None:
                        publication.abort()

            live()
            task = asyncio.create_task(work())
            self._tasks.add(task)

            def settled(done):
                self._tasks.discard(done)
                if not done.cancelled():
                    done.exception()  # Consume late failure without logging payloads.

            task.add_done_callback(settled)
            done, _ = await asyncio.wait((task,), timeout=max(0, deadline-asyncio.get_running_loop().time()))
            if task not in done:
                _deny()
            result = task.result()
            # Work completion yields back to this caller. Revalidate at the
            # actual publication boundary, not only inside the completed task.
            if len(self._tasks) >= 32:
                _deny()
            task = asyncio.create_task(require_current())
            self._tasks.add(task)
            task.add_done_callback(settled)
            done, _ = await asyncio.wait((task,), timeout=max(0, deadline-asyncio.get_running_loop().time()))
            if task not in done:
                _deny()
            task.result()
            live()
            if publication is not None:
                result = publication.commit(now_ms=self._wall())
            return result
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            active = False
            if publication is not None:
                publication.abort()
            if task is not None and not task.done():
                task.cancel()
