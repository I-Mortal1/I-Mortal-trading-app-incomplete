import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {LocalTradingAgent} from '../src/runtime.mjs';
import {softwareBrokerBackend} from './broker-backend-fixture.mjs';
import {softwareFeeBackend} from './fee-backend-fixture.mjs';
const now=1700000000000,caller={accountId:'account-a',agentId:'agent-a',ownerDeviceId:'device-a'};
async function fixture(){
 const state={enabled:true,reads:0,lookups:0,tracked:true};
 const journal={reserve:async()=>{},record:async()=>{},hasOrder:async()=>{state.lookups++;if(state.revokeInLookup)state.enabled=false;return state.tracked;}};
 const runtime=new LocalTradingAgent({clock:()=>now,journal,credentials:{resolve:async()=>({})},authority:{verifyGrant:async()=>state.enabled,verifyExchangePermissions:async()=>true},factory:async()=>({probe:async()=>({authenticated:true}),order:async()=>{state.reads++;return {id:'order-one',symbol:'BTC/USD',status:'open',filled:0,remaining:1};},close:async()=>{}}),feeBackend:softwareFeeBackend(()=>now),brokerBackend:softwareBrokerBackend(()=>now),transactionHistory:{record:async()=>{}}});
 const grant={id:randomUUID(),kind:'limit-order',...caller,exchangeId:'kraken',network:'Exchange account',market:'BTC/USD',credentialRef:'synthetic-handle',expiresAt:now+60000,maxAmount:'1',maxNotional:'100',maxTotalNotional:'150'};
 const {connectionId}=await runtime.connect(grant,caller);
 return {state,runtime,connectionId};
}
test('revocation during tracked-order lookup prevents exchange read',async()=>{
 const f=await fixture();f.state.revokeInLookup=true;
 await assert.rejects(f.runtime.orderStatus(f.connectionId,caller,'order-one'),/^Error: TRADING_GRANT_REVOKED$/);assert.equal(f.state.lookups,1);assert.equal(f.state.reads,0);
});
for(const field of ['accountId','agentId','ownerDeviceId'])test(`foreign ${field} cannot query tracked order or exchange`,async()=>{
 const f=await fixture();await assert.rejects(f.runtime.orderStatus(f.connectionId,{...caller,[field]:'other'},'order-one'),/^Error: UNKNOWN_AGENT_CONNECTION$/);assert.equal(f.state.lookups,0);assert.equal(f.state.reads,0);
});
test('untracked order never reaches exchange',async()=>{
 const f=await fixture();f.state.tracked=false;await assert.rejects(f.runtime.orderStatus(f.connectionId,caller,'order-one'),/^Error: UNKNOWN_ORDER$/);assert.equal(f.state.reads,0);
});
test('current owned tracked order retains public observation',async()=>{
 const f=await fixture();const result=await f.runtime.orderStatus(f.connectionId,caller,'order-one');assert.equal(result.status,'open');assert.equal(f.state.reads,1);
});

