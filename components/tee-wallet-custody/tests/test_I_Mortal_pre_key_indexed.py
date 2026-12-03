"""I_Mortal indexed-port public fixtures; no SQL/native authority acceptance."""
import asyncio,hashlib,json,sys,unittest
from dataclasses import asdict,replace
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]),str(Path(__file__).resolve().parent)]
from imortal_custody.common import canonical,CustodyDenied
from imortal_custody.treasury_event_intent import parse_public_pre_key_event
from imortal_custody.treasury_pre_key_indexed import IndexedPreKeyReservations,NativePreKeyAdmission
import test_I_Mortal_pre_key_event as event_fixture

class Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.peer=object();self.raw=canonical(event_fixture.Tests().sample())
        self.state=dict(wall=1001,tick=100,allowed=True,admits=0,reserves=0,verifies=0)
        v=json.loads(self.raw)
        def digest(domain,value):return hashlib.sha256(domain+canonical(value)).hexdigest()
        self.binding=NativePreKeyAdmission(
          digest(b'I-MORTAL:AUDIT-ACCOUNT:V1\x00',dict(tenant=v['tenant'],account=v['account'])),
          digest(b'I-MORTAL:PRE-KEY-EVENT-ID:V1\x00',dict(tenant=v['tenant'],account=v['account'],event_id=v['event_id'])),
          digest(b'I-MORTAL:PRE-KEY-EVENT-NONCE:V1\x00',dict(tenant=v['tenant'],account=v['account'],nonce=v['nonce'])),
          parse_public_pre_key_event(self.raw,now=1001).digest(),'a'*64,'b'*64)
        async def admit(peer,raw):
            self.assertIs(peer,self.peer);self.assertEqual(raw,self.raw);self.state['admits']+=1;return self.binding
        async def current(*args):return self.state['allowed']
        async def reserve(peer,binding,raw,current):
            await current();self.state['reserves']+=1
            return canonical({**asdict(binding),'protocol':'imortal-pre-key-indexed-commit-v1',
              'committed':True,'affected':1,'checkpoint_digest':'c'*64,'sequence':1})
        async def verify(peer,binding,raw,wire,current):
            await current();self.state['verifies']+=1;return True
        self.ports=dict(admit=admit,current=current,reserve_native=reserve,verify_native=verify,
          store_epoch='a'*64,clock=lambda:self.state['wall'],monotonic=lambda:self.state['tick'])
        self.port=IndexedPreKeyReservations(**self.ports)
    async def test_positive_no_caller_visible_receipt_or_handle(self):
        self.assertIsNone(await self.port.reserve(self.peer,self.raw))
        self.assertEqual((self.state['reserves'],self.state['verifies']),(1,1))
    async def test_invalid_wire_denies_before_admission(self):
        with self.assertRaises(CustodyDenied):await self.port.reserve(self.peer,b'{}')
        self.assertEqual(self.state['admits'],0)
    async def test_wrong_admitted_event_denies_before_store(self):
        self.binding=replace(self.binding,event_ref='f'*64)
        with self.assertRaises(CustodyDenied):await self.port.reserve(self.peer,self.raw)
        self.assertEqual(self.state['reserves'],0)
    async def test_revoked_scope_never_reserves(self):
        self.state['allowed']=False
        with self.assertRaises(CustodyDenied):await self.port.reserve(self.peer,self.raw)
        self.assertEqual(self.state['reserves'],0)
    async def test_public_ack_without_independent_verification_denies(self):
        async def reject(*args):return False
        self.port=IndexedPreKeyReservations(**{**self.ports,'verify_native':reject})
        with self.assertRaises(CustodyDenied):await self.port.reserve(self.peer,self.raw)
        self.assertEqual(self.state['reserves'],1)
    async def test_foreign_ack_and_boolean_sequence_deny(self):
        for field,value in (('event_ref','f'*64),('sequence',True),('affected',True)):
            self.setUp();original=self.ports['reserve_native']
            async def forged(*args):
                value_dict=json.loads(await original(*args));value_dict[field]=value;return canonical(value_dict)
            self.port=IndexedPreKeyReservations(**{**self.ports,'reserve_native':forged})
            with self.assertRaises(CustodyDenied):await self.port.reserve(self.peer,self.raw)
            self.assertEqual(self.state['verifies'],0)
    async def test_callback_binding_mutation_denies_before_store(self):
        async def current(peer,binding,raw):
            object.__setattr__(binding,'account_ref','f'*64);return True
        self.port=IndexedPreKeyReservations(**{**self.ports,'current':current})
        with self.assertRaises(CustodyDenied):await self.port.reserve(self.peer,self.raw)
        self.assertEqual(self.state['reserves'],0)
    async def test_expiry_during_reservation_withholds_verification(self):
        original=self.ports['reserve_native']
        async def late(*args):
            wire=await original(*args);self.state['wall']=1060;return wire
        self.port=IndexedPreKeyReservations(**{**self.ports,'reserve_native':late})
        with self.assertRaises(CustodyDenied):await self.port.reserve(self.peer,self.raw)
        self.assertEqual(self.state['verifies'],0)
    async def test_canceled_stubborn_store_keeps_slot_until_settlement(self):
        entered=asyncio.Event();release=asyncio.Event();canceled=asyncio.Event();original=self.ports['reserve_native']
        async def stubborn(*args):
            entered.set()
            try:await release.wait()
            except asyncio.CancelledError:canceled.set();await release.wait()
            return await original(*args)
        self.port=IndexedPreKeyReservations(**{**self.ports,'reserve_native':stubborn})
        task=asyncio.create_task(self.port.reserve(self.peer,self.raw))
        try:
            await asyncio.wait_for(entered.wait(),1);task.cancel()
            self.assertIsInstance((await asyncio.gather(task,return_exceptions=True))[0],asyncio.CancelledError)
            await asyncio.wait_for(canceled.wait(),1);self.assertEqual(len(self.port._pending),1)
        finally:
            release.set();await asyncio.gather(task,return_exceptions=True)
            await asyncio.gather(*tuple(self.port._pending),return_exceptions=True)
        self.assertEqual(self.state['reserves'],0);self.assertEqual(self.state['verifies'],0)
    async def test_closed_port_denies_before_native_admission(self):
        self.port.close()
        with self.assertRaises(CustodyDenied):await self.port.reserve(self.peer,self.raw)
        self.assertEqual(self.state['admits'],0)

if __name__=='__main__':unittest.main()
