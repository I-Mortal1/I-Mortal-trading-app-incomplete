"""I_Mortal catalog capture/currentness adapter candidate, not a native verifier.

Native capture must query the actual admitted connection after the challenge.
Native verification must bind peer, exact operation, connection, current DB/store
epoch and independently approved pins; hold that same connection/snapshot through
execution. No such native ports/DB capture are implemented here. Models receive
neither this gate, its callbacks, native references nor local leases.
"""
import asyncio
from inspect import iscoroutinefunction
from dataclasses import dataclass
import math
import re
import secrets
import time

from market_catalog_review import inspect_market_catalog
from market_database_mapping import map_database_call
from market_journal_receiver import CommittedJournalResult


def _deny():
    raise ValueError('PUBLIC_MARKET_CATALOG_CAPTURE_REQUIRED') from None


@dataclass(frozen=True, slots=True, repr=False)
class CatalogChallenge:
    nonce: str
    operation_digest: str
    database_ref: str
    store_epoch: str
    catalog_digest: str


@dataclass(frozen=True, slots=True, repr=False)
class NativeCatalogCapture:
    nonce: str
    operation_digest: str
    database_ref: str
    store_epoch: str
    connection_ref: str
    captured_ms: int
    expires_ms: int
    catalog_wire: bytes


class _CatalogLease:
    __slots__ = ()

    def __repr__(self):
        return '<I_Mortal broker-local catalog lease; not authority>'


class MarketCatalogCaptureGate:
    """Local continuity/freshness only; accepted native capture is mandatory.

    Pinned metadata digest/database/store references are trusted deployment
    inputs from independent approval, never request/capture-selected pins.
    Native connection lifetime/termination and atomic execution remain external.
    """
    def __init__(self, *, capture_native, verify_native, catalog_digest, database_ref,
                 store_epoch, execute_native=None,
                 wall_ms=lambda: time.time_ns() // 1_000_000, monotonic=time.monotonic):
        if (not iscoroutinefunction(capture_native) or not iscoroutinefunction(verify_native)
                or any(type(v) is not str or re.fullmatch(r'[a-f0-9]{64}',v) is None or v=='0'*64
                    for v in (catalog_digest,database_ref,store_epoch))
                or not callable(wall_ms) or not callable(monotonic)):
            _deny()
        if execute_native is not None and not iscoroutinefunction(execute_native):
            _deny()
        self._capture, self._verify = capture_native, verify_native
        self._execute = execute_native
        self._digest, self._database, self._epoch = catalog_digest, database_ref, store_epoch
        self._wall, self._tick, self._records, self._pending = wall_ms, monotonic, {}, set()
        self._last, self._last_tick, self._closed = -1, -1, False
        self._executing, self._execution_tasks = set(), set()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._records.clear()  # Not native connection termination evidence.
        try:
            owner = asyncio.current_task()
        except RuntimeError:
            owner = None
        for task in tuple(self._pending | self._execution_tasks):
            if task is not owner and not task.done() and not task.cancelling():
                task.cancel()
        # Settlement hooks retain occupied slots and retire consumed leases.

    def retire(self, lease):
        if type(lease) is _CatalogLease:
            self._records.pop(lease,None)

    def _observe(self):
        try:
            wall,tick=self._wall(),self._tick()
            if (self._closed or type(wall) is not int or wall<0 or wall<self._last
                    or type(tick) not in (int,float) or not math.isfinite(tick) or tick<0 or tick<self._last_tick):
                _deny()
            self._last,self._last_tick=wall,tick
            for lease,row in tuple(self._records.items()):
                if wall>=row[3].expires_ms or tick>=row[4]:
                    self._records.pop(lease)
            return wall,tick
        except Exception:
            self.close()
            _deny()

    async def capture(self, peer, operation):
        task,active,issued=None,True,None
        try:
            call=map_database_call(operation,store_epoch=self._epoch)
            start,tick=self._observe()
            if operation.operation=='reserve' and not start<operation.expires_ms<=start+5000:
                _deny()
            if len(self._records)+len(self._pending)>=32:
                _deny()
            challenge=CatalogChallenge(secrets.token_hex(32),call.operation_digest,self._database,self._epoch,self._digest)

            def live():
                now,elapsed=self._observe()
                if not active or now-start>=1000 or elapsed-tick>=1:
                    _deny()
                return now,elapsed

            async def work():
                nonlocal issued
                live()
                capture=await self._capture(peer,operation,challenge)
                now,_=live()
                if (type(capture) is not NativeCatalogCapture
                        or any(type(getattr(capture,k)) is not str or getattr(capture,k)!=getattr(challenge,k)
                            for k in ('nonce','operation_digest','database_ref','store_epoch'))
                        or type(capture.connection_ref) is not str or re.fullmatch(r'[a-f0-9]{64}',capture.connection_ref) is None
                        or capture.connection_ref=='0'*64
                        or type(capture.captured_ms) is not int or not start<=capture.captured_ms<=now
                        or type(capture.expires_ms) is not int or not now<capture.expires_ms<=start+1000):
                    _deny()
                if operation.operation=='reserve' and capture.expires_ms>operation.expires_ms:
                    _deny()
                if await self._verify(peer,operation,challenge,capture) is not True:
                    _deny()
                live()
                review=inspect_market_catalog(capture.catalog_wire,expected_sha256=self._digest)
                if review.database_ref!=self._database or review.store_epoch!=self._epoch:
                    _deny()
                if await self._verify(peer,operation,challenge,capture) is not True:
                    _deny()
                now,elapsed=live()
                end_tick=tick+(capture.expires_ms-start)/1000
                if now>=capture.expires_ms or elapsed>=end_tick:
                    _deny()
                issued=_CatalogLease()
                self._records[issued]=(peer,operation,challenge,capture,end_tick)
                return issued

            task=asyncio.create_task(work());self._pending.add(task)
            def settled(done):
                self._pending.discard(done)
                if not done.cancelled():done.exception()
            task.add_done_callback(settled)
            done,_=await asyncio.wait((task,),timeout=1)
            if task not in done:_deny()
            lease=task.result();live()
            if lease not in self._records:_deny()
            return lease
        except asyncio.CancelledError:
            if issued is not None:self.retire(issued)
            raise
        except Exception:
            if issued is not None:self.retire(issued)
            _deny()
        finally:
            active=False
            if task is not None and not task.done():task.cancel()

    async def require_current(self, lease, peer, operation):
        row,task=None,None
        try:
            call=map_database_call(operation,store_epoch=self._epoch);self._observe()
            row=self._records.get(lease) if type(lease) is _CatalogLease else None
            if row is None or row[0] is not peer or row[1] is not operation or row[2].operation_digest!=call.operation_digest:
                _deny()
            if len(self._pending)>=32:_deny()
            task=asyncio.create_task(self._verify(peer,operation,row[2],row[3]));self._pending.add(task)
            def settled(done):
                self._pending.discard(done)
                if not done.cancelled():done.exception()
            task.add_done_callback(settled)
            remaining=min(1,(row[3].expires_ms-self._last)/1000,row[4]-self._last_tick)
            done,_=await asyncio.wait((task,),timeout=remaining)
            if task not in done or task.result() is not True:_deny()
            self._observe()
            if self._records.get(lease) is not row:_deny()
            return True
        except asyncio.CancelledError:
            if row is not None and row[0] is peer and row[1] is operation:self.retire(lease)
            raise
        except Exception:
            if row is not None and row[0] is peer and row[1] is operation:self.retire(lease)
            _deny()
        finally:
            if task is not None and not task.done():task.cancel()

    async def execute_once(self, lease, peer, operation, *, authorize=None):
        """Trusted executor handoff only; native atomic connection use is external.

        execute_native(peer, operation, call, challenge, capture, current) must
        independently verify/hold the same actual connection and commit proof.
        No native executor is installed by default. Returned data stays broker-
        local; it is not a transaction-signing or model capability.
        """
        task,active,owned=None,True,False
        try:
            if authorize is not None and not iscoroutinefunction(authorize):_deny()
            call=map_database_call(operation,store_epoch=self._epoch)
            now,tick=self._observe()
            row=self._records.get(lease) if type(lease) is _CatalogLease else None
            if (row is None or row[0] is not peer or row[1] is not operation
                    or lease in self._executing or self._execute is None
                    or len(self._execution_tasks)>=16):
                _deny()
            self._executing.add(lease);owned=True

            def live(*, check_lease=True):
                wall,elapsed=self._observe()
                # Frozen dataclasses are not a trust boundary: a callback can
                # bypass their setter guard. Rebind exact wire/typed parameters
                # after every await before handing the operation to execution.
                if map_database_call(operation,store_epoch=self._epoch)!=call:
                    _deny()
                if (not active or wall-now>=1000 or elapsed-tick>=1
                        or wall>=row[3].expires_ms or elapsed>=row[4]
                        or check_lease and self._records.get(lease) is not row):
                    _deny()

            async def current():
                live()
                if authorize is not None:
                    accepted = await authorize()
                    if accepted is not True:_deny()
                live()
                await self.require_current(lease,peer,operation)
                live()
                if authorize is not None:
                    accepted = await authorize()
                    if accepted is not True:_deny()
                live()
                return True

            async def work():
                try:
                    await current()
                    result=await self._execute(peer,operation,call,row[2],row[3],current)
                    await current()
                    if (type(result) is not CommittedJournalResult or result.committed is not True
                            or type(result.affected) is not int or result.affected!=1
                            or type(result.operation_digest) is not str or result.operation_digest!=call.operation_digest
                            or type(result.store_epoch) is not str or result.store_epoch!=self._epoch
                            or type(result.reservation_id) is not str or result.reservation_id!=operation.reservation_id):
                        _deny()
                    live()
                    return result
                finally:
                    self.retire(lease)
                    self._executing.discard(lease)

            live()
            task=asyncio.create_task(work());self._execution_tasks.add(task)
            def settled(done):
                self._execution_tasks.discard(done)
                self._executing.discard(lease)
                self.retire(lease)
                if not done.cancelled():done.exception()
            task.add_done_callback(settled)
            remaining=min(1,(row[3].expires_ms-now)/1000,row[4]-tick)
            done,_=await asyncio.wait((task,),timeout=remaining)
            if task not in done:_deny()
            # Successful work deliberately retires its one-use lease in finally.
            # Keep deadline/closure checks at publication without reviving it.
            result=task.result();live(check_lease=False)
            return result
        except asyncio.CancelledError:
            raise
        except Exception:
            _deny()
        finally:
            active=False
            if owned:
                self.retire(lease)
                if task is None:self._executing.discard(lease)
            if task is not None and not task.done():task.cancel()
