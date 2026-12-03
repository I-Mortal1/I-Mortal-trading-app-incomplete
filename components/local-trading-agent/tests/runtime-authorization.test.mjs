import {softwareBrokerBackend} from './broker-backend-fixture.mjs';
import {softwareFeeBackend} from './fee-backend-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {LocalTradingAgent} from '../src/runtime.mjs';
const start=1700000000000,caller={accountId:'account',agentId:'agent'};
function fixture(){
 let now=start,authorized=true,permissions=true,reads=0,cancels=0,submits=0,reconciles=0;
 const hooks={},states=[];
 const grant={id:randomUUID(),kind:'limit-order',accountId:'account',agentId:'agent',ownerDeviceId:'device',exchangeId:'kraken',network:'Exchange account',market:'BTC/USD',credentialRef:'handle',expiresAt:start+60000,maxAmount:'1',maxNotional:'100',maxTotalNotional:'1000'};
 const adapter={async probe(){await hooks.probe?.();},async close(){},async order(id,symbol){reads++;await hooks.read?.();return {id,symbol,status:'open',filled:'0',remaining:'1'};},async cancel(){cancels++;await hooks.cancel?.();return {status:'canceled'};},async placeLimit(){submits++;return {id:'known'};}};
 const runtime=new LocalTradingAgent({transactionHistory:{record:async()=>{}},brokerBackend:softwareBrokerBackend(()=>now),feeBackend:softwareFeeBackend(()=>now),authority:{verifyGrant:async()=>authorized,verifyExchangePermissions:async()=>permissions},credentials:{resolve:async()=>({})},journal:{reserve:async()=>{await hooks.reserve?.();},record:async(...v)=>states.push(v),intents:()=>[{providerId:'known'}],reconcile:async()=>{reconciles++;await hooks.reconcile?.();}},factory:()=>adapter,clock:()=>now});
 return {runtime,grant,hooks,states,setNow:v=>now=v,revoke:()=>authorized=false,denyPermissions:()=>permissions=false,counts:()=>({reads,cancels,submits,reconciles})};
}
test('revoked grants cannot read private order status or cancel',async()=>{
 const f=fixture(),{connectionId}=await f.runtime.connect(f.grant,caller);f.revoke();
 await assert.rejects(f.runtime.orderStatus(connectionId,caller,'known'),/REVOKED/);
 await assert.rejects(f.runtime.cancelOrder(connectionId,caller,'known'),/REVOKED/);
 assert.deepEqual(f.counts(),{reads:0,cancels:0,submits:0,reconciles:0});
});
test('permission changes block reads and cancellations before contacting venue',async()=>{
 const f=fixture(),{connectionId}=await f.runtime.connect(f.grant,caller);f.denyPermissions();
 await assert.rejects(f.runtime.orderStatus(connectionId,caller,'known'),/PERMISSION/);
 await assert.rejects(f.runtime.cancelOrder(connectionId,caller,'known'),/PERMISSION/);assert.equal(f.counts().reads,0);
});
test('revocation during status read never releases response or reconciles it',async()=>{
 const f=fixture(),{connectionId}=await f.runtime.connect(f.grant,caller);f.hooks.read=f.revoke;
 await assert.rejects(f.runtime.orderStatus(connectionId,caller,'known'),/REVOKED/);assert.equal(f.counts().reconciles,0);
});
test('revocation during reconciliation prevents subsequent cancellation',async()=>{
 const f=fixture(),{connectionId}=await f.runtime.connect(f.grant,caller);f.hooks.reconcile=f.revoke;
 await assert.rejects(f.runtime.cancelOrder(connectionId,caller,'known'),/REVOKED/);assert.equal(f.counts().cancels,0);
});
test('expiry or disconnect while reading never releases private response',async()=>{
 for(const event of ['expire','disconnect']){
  const f=fixture(),{connectionId}=await f.runtime.connect(f.grant,caller);
  f.hooks.read=()=>event==='expire'?f.setNow(start+60000):f.runtime.disconnect(connectionId,caller);
  await assert.rejects(f.runtime.orderStatus(connectionId,caller,'known'),/EXPIRED|UNKNOWN/);assert.equal(f.counts().reconciles,0);
 }
});
test('revocation during budget reservation prevents venue submission and burns outcome',async()=>{
 const f=fixture(),{connectionId}=await f.runtime.connect(f.grant,caller);f.hooks.reserve=f.revoke;
 await assert.rejects(f.runtime.limitOrder(connectionId,caller,{id:randomUUID(),market:'BTC/USD',side:'buy',amount:'1',price:'80'}),/UNCERTAIN/);
 assert.equal(f.counts().submits,0);assert.equal(f.states[0][2],'uncertain');
});
test('invalid or backwards clock never authorizes private operations',async()=>{
 for(const now of [NaN,Infinity,start-1]){
  const f=fixture(),{connectionId}=await f.runtime.connect(f.grant,caller);f.setNow(now);
  await assert.rejects(f.runtime.orderStatus(connectionId,caller,'known'),/CURRENT_TIME/);assert.equal(f.counts().reads,0);
 }
});
test('unknown or foreign order does not contact provider and cancellation error is redacted',async()=>{
 const f=fixture(),{connectionId}=await f.runtime.connect(f.grant,caller);
 await assert.rejects(f.runtime.orderStatus(connectionId,{...caller,accountId:'foreign'},'known'),/UNKNOWN/);
 await assert.rejects(f.runtime.orderStatus(connectionId,caller,'other'),/UNKNOWN/);assert.equal(f.counts().reads,0);
 f.hooks.cancel=()=>{throw Error('private provider credentials');};
 await assert.rejects(f.runtime.cancelOrder(connectionId,caller,'known'),/^Error: CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED$/);
});
test('connection approval expires or is revoked while probing',async()=>{
 for(const mode of ['expire','revoke']){
  const f=fixture();f.hooks.probe=()=>mode==='expire'?f.setNow(start+60000):f.revoke();
  await assert.rejects(f.runtime.connect(f.grant,caller),/EXPIRED|REVOKED/);
 }
});
