"""I_Mortal trusted supervisor public-response reader candidate, NOT deployed.

NEVER import into a model/worker or expose as a tool. Borrow only the dedicated
binding's result pipe, never caller-selected paths/descriptors. Native factory,
exclusive descriptor ownership, actual current authority and workload retirement
remain independent requirements. This module never launches or kills anything.
"""
import asyncio
import hashlib
import math
import os
import time

from market_dispatch import MarketAdmission
from market_request import parse_market_request
from market_request_frame import PublicMarketResponseFrame
from supervisor_market_gate import SupervisedMarketGate
from supervisor_pipe_binding import SupervisorPipeBinding


def _deny():
    raise ValueError('SUPERVISED_PUBLIC_RESPONSE_REQUIRED') from None


async def read_owned_conversation_reply(binding, registry, exchange, *,
                                        require_current, deadline):
    """Read one owned reply for inspection by the trusted broker."""
    from analysis_conversation_frame import OutstandingAnalysisExchange

    if (type(binding) is not SupervisorPipeBinding
            or type(registry) is not OutstandingAnalysisExchange
            or type(deadline) not in (int, float) or not math.isfinite(deadline)):
        _deny()
    endpoint = binding._request_endpoint
    if (endpoint is None or endpoint._conversation_registry is not registry
            or endpoint._grant is not exchange
            or binding._account != exchange.account_id
            or binding._epoch != exchange.epoch_id):
        _deny()
    loop = asyncio.get_running_loop()

    async def current():
        if loop.time() >= deadline:
            raise TimeoutError('SUPERVISED_PUBLIC_RESPONSE_EXPIRED')
        now_ms = await require_current(exchange)
        if loop.time() >= deadline:
            raise TimeoutError('SUPERVISED_PUBLIC_RESPONSE_EXPIRED')
        if binding._valid() is not True:
            _deny()
        if loop.time() >= deadline:
            raise TimeoutError('SUPERVISED_PUBLIC_RESPONSE_EXPIRED')
        if (binding._account != exchange.account_id or binding._epoch != exchange.epoch_id
                or binding._request_endpoint is not endpoint
                or endpoint._conversation_registry is not registry
                or endpoint._grant is not exchange):
            _deny()
        return now_ms

    acquired = False
    try:
        async with asyncio.timeout_at(deadline):
            now_ms = await current()
            registry.next_reply_read_size(exchange, now_ms=now_ms)
            if binding._claim_public_response() is not True:
                _deny()
            acquired = True
            if loop.time() >= deadline:
                raise TimeoutError('SUPERVISED_PUBLIC_RESPONSE_EXPIRED')
            while True:
                now_ms = await current()
                size = registry.next_reply_read_size(exchange, now_ms=now_ms)
                try:
                    chunk = os.read(binding._fds[1], size)
                except BlockingIOError:
                    await asyncio.sleep(0.01)
                    continue
                now_ms = await current()
                if chunk == b'':
                    return registry.finish_reply_at_eof(exchange, now_ms=now_ms)
                registry.feed_reply(exchange, chunk, now_ms=now_ms)
    except BaseException:
        if acquired:
            binding.close()
        raise


async def exchange_owned_conversation(binding, registry, exchange, *,
                                      require_current, deadline):
    """Run the owned transport and return a decoded reply for inspection."""
    from analysis_conversation_frame import (
        AnalysisConversationExchange, OutstandingAnalysisExchange,
    )
    from supervisor_public_request_sender import send_owned_conversation_request
    from supervisor_request_endpoint import OwnedPublicRequestEndpoint

    if (type(binding) is not SupervisorPipeBinding
            or type(registry) is not OutstandingAnalysisExchange
            or type(exchange) is not AnalysisConversationExchange
            or type(deadline) not in (int, float) or not math.isfinite(deadline)
            or binding._account != exchange.account_id
            or binding._epoch != exchange.epoch_id):
        _deny()
    endpoint = binding._request_endpoint
    if type(endpoint) is not OwnedPublicRequestEndpoint:
        _deny()
    loop = asyncio.get_running_loop()

    async def current(candidate):
        if candidate is not exchange or loop.time() >= deadline:
            _deny()
        now_ms = await require_current(exchange)
        if (loop.time() >= deadline or binding._valid() is not True
                or loop.time() >= deadline or binding._account != exchange.account_id
                or binding._epoch != exchange.epoch_id
                or binding._request_endpoint is not endpoint):
            _deny()
        return now_ms

    claimed = False
    try:
        async with asyncio.timeout_at(deadline):
            registry.claim(exchange, now_ms=await current(exchange))
            claimed = True
            await send_owned_conversation_request(
                endpoint, binding, registry, exchange,
                require_current=current, deadline=deadline)
            return await read_owned_conversation_reply(
                binding, registry, exchange,
                require_current=current, deadline=deadline)
    except BaseException:
        if claimed:
            try:
                binding.close()
            finally:
                registry.retire()
        raise


async def inspect_owned_conversation_reply(binding, registry, exchange, *,
                                           require_current, inspect_reply, deadline,
                                           wire=False):
    """Inspect the retained reply through a trusted broker bridge.

    The caller supplies the authenticated inspection port and independent
    currentness port. Byte transports must opt in with wire=True.
    Verified worker retirement remains a separate step.
    """
    from analysis_conversation_frame import (
        AnalysisConversationExchange, OutstandingAnalysisExchange,
    )

    if (type(binding) is not SupervisorPipeBinding
            or type(registry) is not OutstandingAnalysisExchange
            or type(exchange) is not AnalysisConversationExchange
            or type(wire) is not bool
            or type(deadline) not in (int, float) or not math.isfinite(deadline)):
        _deny()
    endpoint = binding._request_endpoint
    if (endpoint is None or endpoint._conversation_registry is not registry
            or endpoint._grant is not exchange):
        _deny()
    loop = asyncio.get_running_loop()

    async def current():
        if loop.time() >= deadline:
            raise TimeoutError('SUPERVISED_PUBLIC_RESPONSE_EXPIRED')
        now_ms = await require_current(exchange)
        if (binding._valid() is not True or loop.time() >= deadline
                or binding._account != exchange.account_id or binding._epoch != exchange.epoch_id
                or binding._request_endpoint is not endpoint
                or endpoint._conversation_registry is not registry or endpoint._grant is not exchange):
            _deny()
        registry.require_reply_current(exchange, now_ms=now_ms)
        return now_ms

    registry.begin_reply_inspection(exchange)
    try:
        async with asyncio.timeout_at(deadline):
            now_ms = await current()
            if wire:
                request = registry.prepare_reply_inspection_wire(exchange, now_ms=now_ms)
            else:
                request = registry.prepare_reply_inspection(exchange, now_ms=now_ms)
            decision = await inspect_reply(request)
            registry.check_reply_inspection(exchange, decision, now_ms=await current())
    except BaseException:
        try:
            binding.close()
        finally:
            registry.retire()
        raise
    finally:
        registry.end_reply_inspection()


class SupervisedPublicResponseReader:
    __slots__ = ('_gate', '_binding', '_grant', '_request', '_used')

    def __init__(self, *, gate, binding, grant, request_wire):
        try:
            if (type(gate) is not SupervisedMarketGate
                    or type(binding) is not SupervisorPipeBinding
                    or type(grant) is not MarketAdmission
                    or gate._binding is not binding
                    or any(type(v) is not str for v in (grant.account_id, grant.epoch_id,
                        grant.catalog_id, grant.request_id, grant.request_sha256))
                    or type(grant.expires_ms) is not int
                    or not 0 < grant.expires_ms <= 9007199254740991):
                _deny()
            request = parse_market_request(request_wire)
            if (grant.catalog_id != request['catalog_id']
                    or grant.request_id != request['request_id']
                    or grant.request_sha256 != hashlib.sha256(request_wire).hexdigest()):
                _deny()
            # Validate snapshot shape/first-vs-continuation context without IO.
            PublicMarketResponseFrame(request_wire, expected_snapshot_id=grant.snapshot_id).close()
        except (AttributeError, ValueError, TypeError, OverflowError, RecursionError):
            _deny()
        self._gate, self._binding, self._grant = gate, binding, grant
        self._request, self._used = request_wire, False

    def __repr__(self):
        return '<I_Mortal supervised public-response reader; scope omitted>'

    async def read(self):
        if self._used:
            _deny()
        self._used = True
        decoder = None
        acquired = False
        try:
            start_wall, start_tick = time.time_ns() // 1_000_000, time.monotonic()
            if (type(start_wall) is not int or type(start_tick) not in (int, float)
                    or not math.isfinite(start_tick) or start_tick < 0
                    or not start_wall < self._grant.expires_ms <= start_wall + 5000):
                _deny()
            end_tick = start_tick + (self._grant.expires_ms - start_wall) / 1000
            last_wall, last_tick = start_wall, start_tick

            def live():
                nonlocal last_wall, last_tick
                wall, tick = time.time_ns() // 1_000_000, time.monotonic()
                if (type(wall) is not int or wall < last_wall or wall >= self._grant.expires_ms
                        or type(tick) not in (int, float) or not math.isfinite(tick)
                        or tick < last_tick or tick >= end_tick):
                    _deny()
                last_wall, last_tick = wall, tick

            async def current():
                live()
                if await self._gate.current(self._binding, self._grant) is not True:
                    _deny()
                live()
                if self._gate.poll_local() is not True:
                    _deny()
                live()

            # Actual gate validates exact recorded grant identity before claim.
            await current()
            endpoint = self._binding._request_endpoint
            if endpoint is not None and not endpoint._completed_for(self._binding, self._grant):
                _deny()
            if self._binding._claim_public_response() is not True:
                _deny()  # Do not retire another reader's acquired binding.
            acquired = True
            decoder = PublicMarketResponseFrame(self._request,
                        expected_snapshot_id=self._grant.snapshot_id)
            total = 0
            while True:
                await current()
                try:
                    # Read only the fixed, metadata-checked public result role.
                    # A bounded probe byte also detects trailing data at the cap.
                    chunk = os.read(self._binding._fds[1], min(4096, 65541 - total))
                except BlockingIOError:
                    await asyncio.sleep(0.01)
                    live()
                    continue
                live()
                await current()
                if type(chunk) is not bytes:
                    _deny()
                if chunk == b'':
                    wire = decoder.finish()  # Real os.read EOF, never a wire flag.
                    await current()
                    return wire  # Public bytes only, no execute/authorize capability.
                if type(chunk) is not bytes or not chunk or total + len(chunk) > 65540:
                    _deny()
                total += len(chunk)
                decoder.feed(chunk)
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            try:
                if decoder is not None:
                    decoder.close()
            finally:
                # Decoder cleanup must not skip owned channel retirement.
                # This invalidates admission; it does not kill/reap the workload.
                if acquired or self._binding._closed:
                    self._gate.close()
