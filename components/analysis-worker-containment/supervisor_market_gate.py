"""I_Mortal trusted pipe/admission composition candidate, not an authority.

Install only in the dedicated accepted supervisor. Resolve/reserve are separately
admitted native identity/catalog and durable one-use store ports. Never install
this class or its callbacks in a model process. No accepting defaults, local
replay fallback, transport, credentials or signing implementation is provided.
"""
from inspect import iscoroutinefunction
import asyncio
import math

from market_admission import MarketAdmissionGate
from supervisor_pipe_binding import SupervisorPipeBinding


def _deny():
    raise ValueError('PUBLIC_MARKET_BROKER_REQUIRED') from None


class SupervisedMarketGate:
    def __init__(self, *, binding, resolve, reserve):
        if (type(binding) is not SupervisorPipeBinding
                or not iscoroutinefunction(resolve) or not iscoroutinefunction(reserve)):
            _deny()
        self._binding, self._closed = binding, False

        async def resolve_owned(peer, wire):
            if peer is not binding or not self.poll_local():
                _deny()
            result = await resolve(peer, wire)
            if not self.poll_local():
                _deny()
            return result

        async def current_owned(peer, grant):
            if peer is not binding:
                return False
            if not self.poll_local():
                return False
            accepted = await binding.current(peer, grant)
            return accepted is True and self.poll_local()

        async def reserve_owned(peer, grant):
            if not self.poll_local():
                _deny()
            accepted = await current_owned(peer, grant)
            if accepted is not True:
                _deny()
            result = await reserve(peer, grant)
            if not self.poll_local():
                _deny()
            accepted = await current_owned(peer, grant)
            if accepted is not True:
                _deny()
            return result  # Never roll back a reservation after late failure.

        self._gate = MarketAdmissionGate(resolve=resolve_owned,
            current=current_owned, reserve=reserve_owned)
        self._watchdog_handle = None
        try:
            # This trusted adapter already requires a dedicated asyncio owner.
            # Never install this timer in an agent/model process.
            self._watchdog_loop = asyncio.get_running_loop()
            self._watchdog_last = self._watchdog_loop.time()
            if not math.isfinite(self._watchdog_last) or self._watchdog_last < 0:
                _deny()
            if not self.poll_local():
                _deny()
            self._watchdog_handle = self._watchdog_loop.call_later(0.1, self._watchdog_tick)
        except BaseException:
            self.close()
            raise

    def __repr__(self):
        return '<I_Mortal supervised public-market gate; redacted>'

    def close(self):
        if not self._closed:
            self._closed = True
            handle, self._watchdog_handle = self._watchdog_handle, None
            try:
                if handle is not None:
                    handle.cancel()
            finally:
                try:
                    self._binding.close()
                finally:
                    # Retire grants/pending work even when physical cleanup
                    # interrupts. Native uncertain-resource cleanup is separate.
                    self._gate.close()

    def _watchdog_tick(self):
        try:
            handle, self._watchdog_handle = self._watchdog_handle, None
            if handle is not None:
                handle.cancel()
            if self._closed:
                return
            if asyncio.get_running_loop() is not self._watchdog_loop:
                _deny()
            now = self._watchdog_loop.time()
            if (not math.isfinite(now) or now < self._watchdog_last
                    or now - self._watchdog_last > 0.5 or not self.poll_local()):
                _deny()
            self._watchdog_last = now
            self._watchdog_handle = self._watchdog_loop.call_later(0.1, self._watchdog_tick)
        except Exception:
            # A timer failure must never silently stop monitoring a live gate.
            self.close()
        except BaseException:
            # Preserve interrupts only after retiring admission and resources.
            self.close()
            raise

    def poll_local(self):
        """Trusted supervisor/watchdog hook, never a model or authority port.

        Local drift permanently retires admissions, including idle/in-flight
        work. The accepted supervisor must schedule this and terminate/reap the
        workload independently; a True result grants no account/JIT authority.
        """
        if self._closed:
            return False
        try:
            now = self._watchdog_loop.time()
            if (asyncio.get_running_loop() is not self._watchdog_loop
                    or not math.isfinite(now) or now < self._watchdog_last
                    or now - self._watchdog_last > 0.5
                    or self._binding._valid() is not True):
                self.close()
                return False
            after = self._watchdog_loop.time()
            if (not math.isfinite(after) or after < now
                    or after - self._watchdog_last > 0.5):
                self.close()
                return False
            return True
        except BaseException:
            self.close()
            raise

    async def admit(self, peer, wire):
        if peer is not self._binding:
            _deny()  # Foreign callers cannot evict the owned channel.
        try:
            if not self.poll_local():
                _deny()
            result = await self._gate.admit(peer, wire)
            if not self.poll_local():
                _deny()
            return result
        except BaseException:
            self.close()
            raise

    async def current(self, peer, grant):
        # The inner gate protects exact grant identity/owner and expiry; a foreign
        # peer or cloned record must not close another owner's channel.
        if self._closed:
            _deny()
        try:
            return await self._gate.current(peer, grant)
        finally:
            # Native/currentness failure can retire the owned pipe binding.
            # Propagate that retirement to pending identity/reservation work;
            # do not leave it running until an unrelated deadline expires.
            # Foreign peer/clone denial never retires the binding itself.
            if self._binding._closed:
                self.close()
