"""I_Mortal fixed journal receiver orchestration candidate, NOT native service.

All peer/currentness/independent nonce/backend ports require accepted native
implementations. No SQL, database credentials, files, network or signing code.
Do not install this receiver or its ports in a model/client harness.
"""
import asyncio
from inspect import iscoroutinefunction
from dataclasses import dataclass
import hashlib
import json
import math
import re
import time


def _deny():
    raise ValueError('PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN') from None


def _encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('ascii')


@dataclass(frozen=True, slots=True, repr=False)
class JournalOperation:
    operation: str
    account_ref: str
    epoch_ref: str
    catalog_ref: str
    request_id: str
    request_digest: str
    reservation_id: str
    expires_ms: int
    command_id: str
    store_epoch: str
    outcome: str | None
    wire: bytes

    @property
    def digest(self):
        return hashlib.sha256(self.wire).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class JournalPeerBinding:
    account_ref: str
    epoch_ref: str
    catalog_ref: str
    store_epoch: str
    workload_ref: str
    request_id: str
    request_digest: str
    operation: str


@dataclass(frozen=True, slots=True, repr=False)
class CommittedJournalResult:
    operation_digest: str
    store_epoch: str
    reservation_id: str
    committed: bool
    affected: int


def parse_journal_operation(wire, *, store_epoch):
    if (type(store_epoch) is not str or re.fullmatch(r'[a-f0-9]{64}', store_epoch) is None
            or store_epoch == '0' * 64):
        _deny()
    if type(wire) is not bytes or not 1 <= len(wire) <= 2048:
        _deny()
    value = json.loads(wire.decode('utf-8', errors='strict'))
    fields = {'protocol', 'operation', 'account_ref', 'epoch_ref', 'catalog_ref',
              'request_id', 'request_digest', 'reservation_id', 'expires_ms', 'command_id', 'store_epoch'}
    if type(value) is not dict or _encode(value) != wire:
        _deny()
    operation = value.get('operation')
    if operation == 'record-outcome':
        fields.add('outcome')
    if (operation not in ('reserve', 'record-outcome') or set(value) != fields
            or value['protocol'] != 'imortal-market-journal-operation-v1'
            or value['store_epoch'] != store_epoch
            or type(value['expires_ms']) is not int or not 0 < value['expires_ms'] <= 9007199254740991
            or operation == 'record-outcome' and value['outcome'] not in ('observed', 'uncertain')):
        _deny()
    for name, size in [('account_ref',64), ('epoch_ref',64), ('catalog_ref',64),
                       ('request_digest',64), ('request_id',32), ('reservation_id',32),
                       ('command_id',32), ('store_epoch',64)]:
        if type(value[name]) is not str or re.fullmatch(r'[a-f0-9]{'+str(size)+'}', value[name]) is None:
            _deny()
    if value['command_id'] == '0'*32:
        _deny()
    return JournalOperation(operation, value['account_ref'], value['epoch_ref'], value['catalog_ref'],
        value['request_id'], value['request_digest'], value['reservation_id'], value['expires_ms'],
        value['command_id'], value['store_epoch'], value.get('outcome'), wire)


class MarketJournalReceiver:
    """Fixed typed native-port mapping only; no native/DB implementation here.

    authenticate(peer, operation) independently resolves exact authorized scope.
    current(peer, binding, operation) verifies current operation-specific authority.
    consume_command(peer,binding,operation,current) must be independently durable,
    exact-caller/operation bound and protected against journal restore. Native
    consumption must check current at point of use; no reset on errors/cancel.
    reserve_committed/outcome_committed(peer,binding,operation,current) must keep
    the exact request-lifetime authority and return only after database commit proof.
    """
    def __init__(self, *, authenticate, current, consume_command,
                 reserve_committed, outcome_committed, store_epoch,
                 wall_ms=lambda: time.time_ns() // 1_000_000, monotonic=time.monotonic):
        if (not all(iscoroutinefunction(p) for p in (authenticate, current,
                consume_command, reserve_committed, outcome_committed))
                or type(store_epoch) is not str or re.fullmatch(r'[a-f0-9]{64}', store_epoch) is None
                or store_epoch == '0' * 64
                or not callable(wall_ms) or not callable(monotonic)):
            _deny()
        self._auth, self._current, self._consume = authenticate, current, consume_command
        self._reserve, self._outcome, self._epoch = reserve_committed, outcome_committed, store_epoch
        self._wall, self._tick, self._pending, self._inflight = wall_ms, monotonic, set(), set()

    def _parse(self, wire):
        return parse_journal_operation(wire, store_epoch=self._epoch)

    async def exchange_once(self, peer, wire):
        task, active = None, True
        try:
            operation = self._parse(wire)  # Before any authority/backend callback.
            if len(self._pending) >= 32:
                _deny()
            start, tick = self._wall(), self._tick()
            last, last_tick = start, tick

            def live():
                nonlocal last, last_tick
                wall, elapsed = self._wall(), self._tick()
                if (not active or type(start) is not int or start < 0 or type(wall) is not int
                        or wall < last or wall-start >= 5000
                        or type(tick) not in (int,float) or not math.isfinite(tick) or tick < 0
                        or type(elapsed) not in (int,float) or not math.isfinite(elapsed)
                        or elapsed < last_tick or elapsed-tick >= 5
                        or operation.operation == 'reserve' and not wall < operation.expires_ms <= start+5000):
                    _deny()
                last, last_tick = wall, elapsed

            async def work():
                owned, key = False, None
                try:
                    live()
                    binding = await self._auth(peer, operation)
                    live()
                    if (type(binding) is not JournalPeerBinding
                            or any(type(getattr(binding,n)) is not str
                                or re.fullmatch(r'[a-f0-9]{64}',getattr(binding,n)) is None
                                for n in ('account_ref','epoch_ref','catalog_ref','store_epoch','workload_ref'))
                            or any(getattr(binding,n) != getattr(operation,n)
                                for n in ('account_ref','epoch_ref','catalog_ref','store_epoch'))
                            or type(binding.request_id) is not str or binding.request_id != operation.request_id
                            or type(binding.request_digest) is not str or binding.request_digest != operation.request_digest
                            or type(binding.operation) is not str or binding.operation != operation.operation):
                        _deny()

                    async def current():
                        live()
                        if await self._current(peer, binding, operation) is not True:
                            _deny()
                        live()
                        return True

                    await current()
                    key = (binding.workload_ref, operation.command_id)
                    if key in self._inflight:
                        _deny()
                    self._inflight.add(key)
                    owned = True
                    if await self._consume(peer, binding, operation, current) is not True:
                        _deny()
                    await current()
                    backend = self._reserve if operation.operation == 'reserve' else self._outcome
                    result = await backend(peer, binding, operation, current)
                    await current()
                    if (type(result) is not CommittedJournalResult or result.committed is not True
                            or type(result.affected) is not int or result.affected != 1
                            or type(result.operation_digest) is not str or result.operation_digest != operation.digest
                            or type(result.store_epoch) is not str or result.store_epoch != self._epoch
                            or type(result.reservation_id) is not str or result.reservation_id != operation.reservation_id):
                        _deny()
                    live()
                    return _encode(dict(protocol='imortal-market-journal-result-v1',
                        operation_digest=operation.digest, store_epoch=self._epoch,
                        reservation_id=operation.reservation_id, committed=True, affected=1))
                finally:
                    if owned:
                        self._inflight.discard(key)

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
