"""I_Mortal trusted indexed PRE-KEY orchestration candidate, not native admission.

Ports must be independently admitted TEE/native implementations. Never install
in an app/model/client or expose as a tool. No SQL, network, file, credentials,
key generation or signing implementation. A fixture True is not native proof.
"""
import asyncio
from dataclasses import dataclass
import hashlib,json,math,re,time
from inspect import iscoroutinefunction
from .common import CustodyDenied,canonical,strict_json
from .treasury_event_intent import parse_public_pre_key_event

def _deny():raise CustodyDenied('TREASURY_PRE_KEY_INDEXED_DENIED_OR_UNCERTAIN') from None
def _digest(v):return type(v)is str and re.fullmatch(r'[a-f0-9]{64}',v)is not None and v!='0'*64

@dataclass(frozen=True,slots=True,repr=False)
class NativePreKeyAdmission:
    account_ref:str
    event_ref:str
    nonce_ref:str
    event_digest:str
    store_epoch:str
    workload_ref:str

class IndexedPreKeyReservations:
    """Fixed trusted ports only; no full journal projection or generation output.

    admit resolves exact authenticated peer/account/device/event authority.
    reserve_native must recheck current at its actual effect, encrypt the event
    in the TEE, and call the fixed indexed function with approved opaque indexes.
    verify_native independently verifies committed row, ciphertext/event binding,
    authenticated channel/store/restore lineage and durable checkpoint. It must
    not merely trust the public receipt or locally supplied binding/callback.
    """
    def __init__(self,*,admit,current,reserve_native,verify_native,store_epoch,
                 clock=lambda:time.time_ns()//1_000_000_000,monotonic=time.monotonic):
        if (not all(iscoroutinefunction(p)for p in (admit,current,reserve_native,verify_native))
                or not _digest(store_epoch) or not callable(clock) or not callable(monotonic)):_deny()
        self._admit,self._current,self._reserve,self._verify=admit,current,reserve_native,verify_native
        self._epoch,self._clock,self._tick=store_epoch,clock,monotonic
        self._pending=set();self._closed=False

    def close(self):
        self._closed=True
        try:owner=asyncio.current_task()
        except RuntimeError:owner=None
        for task in tuple(self._pending):
            if task is not owner and not task.done() and not task.cancelling():task.cancel()

    async def reserve(self,peer,raw):
        active=True;task=None;binding=None;fields=None
        try:
            now=self._clock();intent=parse_public_pre_key_event(raw,now=now)
            value=json.loads(intent.canonical);start=self._tick();last=now;last_tick=start
            if self._closed or len(self._pending)>=32:_deny()
            def live():
                nonlocal last,last_tick
                wall,tick=self._clock(),self._tick()
                if (not active or self._closed or type(wall)is not int or not last<=wall<value['expiry']
                    or type(start)not in (int,float) or not math.isfinite(start) or start<0
                    or type(tick)not in (int,float) or not math.isfinite(tick)
                    or tick<last_tick or tick-start>=5):_deny()
                if binding is not None and any(type(getattr(binding,n))is not str or getattr(binding,n)!=v for n,v in fields.items()):_deny()
                last,last_tick=wall,tick
            expected={
                'account_ref':hashlib.sha256(b'I-MORTAL:AUDIT-ACCOUNT:V1\x00'+canonical({
                    'tenant':value['tenant'],'account':value['account']})).hexdigest(),
                'event_ref':hashlib.sha256(b'I-MORTAL:PRE-KEY-EVENT-ID:V1\x00'+canonical({
                    'tenant':value['tenant'],'account':value['account'],'event_id':value['event_id']})).hexdigest(),
                'nonce_ref':hashlib.sha256(b'I-MORTAL:PRE-KEY-EVENT-NONCE:V1\x00'+canonical({
                    'tenant':value['tenant'],'account':value['account'],'nonce':value['nonce']})).hexdigest(),
                'event_digest':intent.digest(),'store_epoch':self._epoch}
            async def work():
                nonlocal binding,fields
                live();returned=await self._admit(peer,intent.canonical);live()
                if type(returned)is not NativePreKeyAdmission:_deny()
                fields={n:getattr(returned,n)for n in (*expected,'workload_ref')}
                if any(not _digest(v)for v in fields.values()) or any(fields[n]!=v for n,v in expected.items()):_deny()
                # Capture primitive values, not a callback-owned mutable object.
                binding=NativePreKeyAdmission(**fields)
                async def current():
                    live()
                    if await self._current(peer,binding,intent.canonical)is not True:_deny()
                    live();return True
                await current()
                wire=await self._reserve(peer,binding,intent.canonical,current)
                await current()
                if type(wire)is not bytes or not 1<=len(wire)<=2048:_deny()
                receipt=strict_json(wire.decode('ascii'))
                keys=set(fields)|{'protocol','committed','affected','checkpoint_digest','sequence'}
                if (type(receipt)is not dict or set(receipt)!=keys or canonical(receipt)!=wire
                    or any(type(receipt[n])is not str or receipt[n]!=v for n,v in fields.items())
                    or type(receipt['protocol'])is not str or receipt['protocol']!='imortal-pre-key-indexed-commit-v1'
                    or receipt['committed']is not True or type(receipt['affected'])is not int or receipt['affected']!=1
                    or not _digest(receipt['checkpoint_digest']) or type(receipt['sequence'])is not int
                    or not 1<=receipt['sequence']<2**63):_deny()
                if await self._verify(peer,binding,intent.canonical,wire,current)is not True:_deny()
                await current()
            live();task=asyncio.create_task(work());self._pending.add(task)
            def settled(done):
                self._pending.discard(done)
                if not done.cancelled():done.exception()
            task.add_done_callback(settled)
            done,_=await asyncio.wait((task,),timeout=5)
            if task not in done:_deny()
            task.result();live()
            # No receipt/capability/key-generation permission escapes this port.
        except asyncio.CancelledError:raise
        except Exception:_deny()
        finally:
            active=False
            if task is not None and not task.done():task.cancel()
