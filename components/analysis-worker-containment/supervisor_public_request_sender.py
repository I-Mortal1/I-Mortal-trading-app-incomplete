"""I_Mortal trusted one-use owned request sender candidate; never model code."""
import asyncio
import math
import time

from market_dispatch import MarketAdmission
from supervisor_market_gate import SupervisedMarketGate
from supervisor_pipe_binding import SupervisorPipeBinding


def _deny():
    raise ValueError('SUPERVISED_PUBLIC_REQUEST_REQUIRED') from None


async def send_owned_conversation_request(endpoint, binding, registry, exchange,
                                          *, require_current, deadline):
    """Send a claimed exchange using the broker's independent currentness check.

    The trusted broker owns the binding and supplies an async check that
    returns trusted epoch milliseconds or raises on denial. The deadline is
    an absolute timestamp on the running event loop's monotonic clock.
    """
    from analysis_conversation_frame import OutstandingAnalysisExchange
    from supervisor_request_endpoint import OwnedPublicRequestEndpoint, _WriterBackpressure

    if (type(endpoint) is not OwnedPublicRequestEndpoint
            or type(registry) is not OutstandingAnalysisExchange):
        _deny()
    loop = asyncio.get_running_loop()
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        _deny()

    async def current():
        if loop.time() >= deadline:
            raise TimeoutError('SUPERVISED_PUBLIC_REQUEST_EXPIRED')
        async with asyncio.timeout_at(deadline):
            now_ms = await require_current(exchange)
        if loop.time() >= deadline:
            raise TimeoutError('SUPERVISED_PUBLIC_REQUEST_EXPIRED')
        return now_ms

    acquired = False
    try:
        now_ms = await current()
        registry.require_claimed(exchange, now_ms=now_ms)
        endpoint._begin_conversation(binding, registry, exchange, now_ms=now_ms)
        acquired = True
        while True:
            now_ms = await current()
            try:
                if endpoint._write_next(binding, exchange, now_ms=now_ms):
                    break
            except _WriterBackpressure:
                async with asyncio.timeout_at(deadline):
                    await asyncio.sleep(0.01)
        now_ms = await current()
        endpoint._finish(binding, exchange, now_ms=now_ms)
        now_ms = await current()
        endpoint._confirm_conversation_delivery(
            binding, registry, exchange, now_ms=now_ms)
    except BaseException:
        if acquired:
            endpoint.close()
        raise


class SupervisedPublicRequestSender:
    def __init__(self, *, gate, binding, grant, request_wire):
        if (type(gate) is not SupervisedMarketGate or type(binding) is not SupervisorPipeBinding
                or type(grant) is not MarketAdmission or gate._binding is not binding
                or binding._request_endpoint is None or type(request_wire) is not bytes
                or not 1 <= len(request_wire) <= 2048):
            _deny()
        self._gate, self._binding, self._grant = gate, binding, grant
        self._wire, self._used = request_wire, False

    async def send(self):
        if self._used:
            _deny()
        self._used = True
        acquired = False
        try:
            wall, tick = time.time_ns() // 1_000_000, time.monotonic()
            if (type(self._grant.expires_ms) is not int
                    or not wall < self._grant.expires_ms <= wall + 5000
                    or not math.isfinite(tick) or tick < 0):
                _deny()
            deadline = tick + (self._grant.expires_ms - wall) / 1000
            last_wall, last_tick = wall, tick

            async def current():
                nonlocal last_wall, last_tick
                now_wall, now_tick = time.time_ns() // 1_000_000, time.monotonic()
                if (now_wall < last_wall or now_wall >= self._grant.expires_ms
                        or not math.isfinite(now_tick) or now_tick < last_tick or now_tick >= deadline):
                    _deny()
                last_wall, last_tick = now_wall, now_tick
                if await self._gate.current(self._binding, self._grant) is not True:
                    _deny()
                # Repeat after asynchronous authority latency, before the effect.
                after_wall, after_tick = time.time_ns() // 1_000_000, time.monotonic()
                if (after_wall < last_wall or after_wall >= self._grant.expires_ms
                        or not math.isfinite(after_tick) or after_tick < last_tick or after_tick >= deadline):
                    _deny()
                last_wall, last_tick = after_wall, after_tick

            await current()
            endpoint = self._binding._request_endpoint
            endpoint._begin(self._binding, self._grant, self._wire)
            acquired = True
            while True:
                await current()
                try:
                    complete = endpoint._write_next(self._binding, self._grant)
                except BlockingIOError:
                    await asyncio.sleep(0.01)
                    continue
                await current()
                if complete:
                    break
            await current()
            endpoint._finish(self._binding, self._grant)
            await current()
            if not endpoint._completed_for(self._binding, self._grant):
                _deny()
            return None  # No grant/descriptor/receipt capability released.
        except asyncio.CancelledError:
            if acquired:self._gate.close()
            raise
        except Exception:
            if acquired:self._gate.close()
            _deny()
        except BaseException:
            if acquired:self._gate.close()
            raise
