"""I_Mortal fixed receiver/catalog-gate composition candidate.

Only trusted broker/native composition may install backend/consumer methods.
There is no database connection, SQL/credential/signer or model-callable port.
Actual native execution/commit/provenance remain unimplemented requirements.
"""
import asyncio
from inspect import iscoroutinefunction
import re
import math
import time

from market_catalog_capture import MarketCatalogCaptureGate
from market_database_mapping import map_database_call
from market_journal_receiver import JournalPeerBinding
from market_command_mapping import map_command_call,inspect_command_commit


def _deny():
    raise ValueError('PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN') from None


class CatalogJournalBackend:
    def __init__(self, *, catalog_gate, store_epoch):
        if (type(catalog_gate) is not MarketCatalogCaptureGate
                or type(store_epoch) is not str or re.fullmatch(r'[a-f0-9]{64}',store_epoch) is None
                or store_epoch=='0'*64 or catalog_gate._epoch!=store_epoch):
            _deny()
        self._gate,self._epoch=catalog_gate,store_epoch

    async def _run(self, expected_operation, peer, binding, operation, require_current):
        lease=None
        try:
            map_database_call(operation,store_epoch=self._epoch)
            if (operation.operation!=expected_operation or type(binding) is not JournalPeerBinding
                    or not iscoroutinefunction(require_current)
                    or any(type(getattr(binding,k)) is not str or getattr(binding,k)!=getattr(operation,k)
                        for k in ('account_ref','epoch_ref','catalog_ref','store_epoch','request_id','request_digest','operation'))
                    or type(binding.workload_ref) is not str or re.fullmatch(r'[a-f0-9]{64}',binding.workload_ref) is None):
                _deny()
            if await require_current() is not True:_deny()
            lease=await self._gate.capture(peer,operation)
            if await require_current() is not True:_deny()
            return await self._gate.execute_once(lease,peer,operation,authorize=require_current)
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            if lease is not None:self._gate.retire(lease)

    async def reserve_committed(self, peer, binding, operation, require_current):
        return await self._run('reserve',peer,binding,operation,require_current)

    async def outcome_committed(self, peer, binding, operation, require_current):
        return await self._run('record-outcome',peer,binding,operation,require_current)


class CommandLedgerConsumer:
    """Bounded trusted-port composition, NOT authenticated native implementation.

    consume_native(peer,binding,operation,call,current) must commit independently.
    verify_native(peer,binding,operation,call,wire,store_ref,store_epoch,current)
    must independently verify actual channel identity, durable commit and restore
    authority. A public ACK or caller-supplied callback is never native authority.
    No ports are provided by default; never install this in a model worker.
    """
    def __init__(self, *, consume_native, verify_native, store_epoch,
                 command_store_ref, command_store_epoch,
                 wall_ms=lambda:time.time_ns()//1_000_000, monotonic=time.monotonic):
        if (not all(iscoroutinefunction(p) for p in (consume_native,verify_native))
                or not callable(wall_ms) or not callable(monotonic)
                or any(type(v) is not str or re.fullmatch(r'[a-f0-9]{64}',v) is None or v=='0'*64
                       for v in (store_epoch,command_store_ref,command_store_epoch))):
            _deny()
        self._consume,self._verify=consume_native,verify_native
        self._epoch,self._store,self._store_epoch=store_epoch,command_store_ref,command_store_epoch
        self._wall,self._tick,self._pending=wall_ms,monotonic,set()
        self._last,self._last_tick,self._closed=-1,-1,False

    def close(self):
        if self._closed:return
        self._closed=True  # Does not terminate native work or undo a command burn.
        try:
            owner=asyncio.current_task()
        except RuntimeError:
            owner=None
        for task in tuple(self._pending):
            if task is not owner and not task.done() and not task.cancelling():
                task.cancel()
        # Keep pending capacity until native callbacks actually settle.

    def _observe(self):
        try:
            wall,tick=self._wall(),self._tick()
            if (self._closed or type(wall) is not int or wall<0 or wall<self._last
                    or type(tick) not in (int,float) or not math.isfinite(tick) or tick<0 or tick<self._last_tick):
                _deny()
            self._last,self._last_tick=wall,tick
            return wall,tick
        except Exception:
            self.close();_deny()

    async def consume_command(self, peer, binding, operation, require_current):
        task,active=None,True
        try:
            call=map_command_call(binding,operation,store_epoch=self._epoch)
            if not iscoroutinefunction(require_current) or len(self._pending)>=32:_deny()
            start,tick=self._observe()
            if operation.operation=='reserve' and not start<operation.expires_ms<=start+5000:_deny()
            end=min(start+5000,operation.expires_ms) if operation.operation=='reserve' else start+5000
            end_tick=tick+(end-start)/1000

            def live():
                wall,elapsed=self._observe()
                if not active or wall>=end or elapsed>=end_tick:_deny()

            async def current():
                live()
                if await require_current() is not True:_deny()
                live();return True

            async def work():
                await current()
                wire=await self._consume(peer,binding,operation,call,current)
                await current()
                inspect_command_commit(wire,binding,operation,store_epoch=self._epoch,
                    expected_command_store_ref=self._store,expected_command_store_epoch=self._store_epoch)
                await current()
                if await self._verify(peer,binding,operation,call,wire,self._store,self._store_epoch,current) is not True:
                    _deny()
                await current();return True

            live();task=asyncio.create_task(work());self._pending.add(task)
            def settled(done):
                self._pending.discard(done)
                if not done.cancelled():done.exception()
            task.add_done_callback(settled)
            done,_=await asyncio.wait((task,),timeout=(end-start)/1000)
            if task not in done or task.result() is not True:_deny()
            live();return True
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            active=False
            if task is not None and not task.done():task.cancel()
