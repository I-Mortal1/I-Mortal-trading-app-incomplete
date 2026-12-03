// I_Mortal trusted software integration only. Real private temporary SQLite,
// mocked fee authorization and authority, inert provider; no keys or real orders.
import {mock,test} from 'node:test';
import assert from 'node:assert/strict';
import {rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {mkdtempSync} from './private-temp.mjs';
mock.module('../src/platform-trade-fee-gate.mjs',{namedExports:{PlatformTradeFeeGate:class{async check(){}async observe(){}}}});
const {TradingStore}=await import('../src/storage.mjs');
const {LocalTradingAgent}=await import('../src/runtime.mjs');
const who=Object.freeze({accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device'});
const grant=Object.freeze({...who,id:'public-grant',exchangeId:'uniswap',network:'Base',market:'A/B',credentialRef:'public-ref',expiresAt:61000,kind:'limit-order',mode:'live',maxAmount:'2',maxNotional:'2',maxTotalNotional:'4'});
async function fixture(run){
 const root=mkdtempSync(join(tmpdir(),'imortal-cancel-integration-')),path=join(root,'journal.db'),state={allowed:true,canceled:0};let store,runtime,connection;
 const setup=()=>{runtime=new LocalTradingAgent({clock:()=>1000,journal:store,authority:{verifyGrant:async()=>state.allowed,verifyExchangePermissions:async()=>true},credentials:{resolve:async()=>({})},factory:async()=>({mode:'live',probe:async()=>{},close:async()=>{},order:async()=>({id:'public-order',symbol:'A/B',status:'open'}),cancel:async id=>{state.canceled++;await state.onCancel?.();return {id};}})});};
 const connect=async()=>{connection=await runtime.connect(grant,who);};
 const disconnect=async()=>{if(connection){const id=connection.connectionId;connection=null;await runtime.disconnect(id,who);}};
 try{
  store=new TradingStore(path);await store.reserve({accountId:who.accountId,grantId:grant.id,intentId:'public-intent',notional:'1',maximum:'2'});await store.record(grant.id,'public-intent','submitted','public-order');setup();await connect();
  const cancel=()=>runtime.cancelOrder(connection.connectionId,who,'public-order');
  const observation=()=>store.cancellationObservation(who.accountId,grant.id,'public-order');
  const reopen=async()=>{await disconnect();store.close();store=null;store=new TradingStore(path);setup();await connect();};
  await run({state,cancel,observation,reopen,getStore:()=>store});
 }finally{await disconnect();store?.close();rmSync(root,{recursive:true,force:true});}
}
test('runtime cancellation acknowledgment persists and reconnect cannot redispatch',()=>fixture(async f=>{
 assert.equal((await f.cancel()).id,'public-order');assert.equal(f.state.canceled,1);assert.equal(f.observation().outcome,'acknowledged');await f.reopen();
 await assert.rejects(f.cancel(),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,1);assert.equal(f.observation().outcome,'acknowledged');
}));
test('runtime uncertain callback remains reserved after reopen without redispatch',()=>fixture(async f=>{
 f.state.onCancel=async()=>{throw Error('SYNTHETIC_PROVIDER_FAILURE');};await assert.rejects(f.cancel(),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.observation().outcome,'uncertain');await f.reopen();
 await assert.rejects(f.cancel(),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,1);assert.equal(f.observation().outcome,'uncertain');
}));
test('revocation after durable cancellation reservation prevents dispatch and retains uncertainty',()=>fixture(async f=>{
 const store=f.getStore(),reserve=store.reserveCancellation.bind(store);store.reserveCancellation=async(...args)=>{await reserve(...args);f.state.allowed=false;};
 await assert.rejects(f.cancel(),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,0);assert.equal(f.observation().outcome,'uncertain');f.state.allowed=true;await f.reopen();
 await assert.rejects(f.cancel(),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,0);
}));
test('post-dispatch revocation preserves actual journal acknowledgment',()=>fixture(async f=>{
 f.state.onCancel=async()=>{f.state.allowed=false;};await assert.rejects(f.cancel(),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.observation().outcome,'acknowledged');assert.equal(f.state.canceled,1);
 f.state.allowed=true;await f.reopen();assert.equal(f.observation().outcome,'acknowledged');await assert.rejects(f.cancel(),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(f.state.canceled,1);
}));
