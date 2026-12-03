import {softwareBrokerBackend} from './broker-backend-fixture.mjs';
import {softwareFeeBackend} from './fee-backend-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { LocalTradingAgent } from '../src/runtime.mjs';
const now=1700000000000, caller={accountId:'account-a',agentId:'agent-a',ownerDeviceId:'device-a'};
const makeGrant=()=>({id:randomUUID(),kind:'limit-order',accountId:'account-a',agentId:'agent-a',ownerDeviceId:'device-a',exchangeId:'kraken',network:'Exchange account',market:'BTC/USD',credentialRef:'native-handle-a',expiresAt:now+60000,maxAmount:'1',maxNotional:'100',maxTotalNotional:'150'});
function setup(options={}) {
  let enabled=true, called=0;
  const intents=new Set(), totals=new Map(), states=[],denials=[];
  const journal={async reserve(entry){const key=entry.grantId+entry.intentId;if(intents.has(key)){denials.push('duplicate');throw new Error('DUPLICATE_INTENT');}const total=(totals.get(entry.grantId)??0n)+BigInt(entry.notional);if(total>BigInt(entry.maximum)){denials.push('budget');throw new Error('TOTAL_BUDGET_EXCEEDED');}intents.add(key);totals.set(entry.grantId,total);},async record(...entry){states.push(entry);}};
  const authority={async verifyGrant(){return enabled && options.owner!==false;},async verifyExchangePermissions(){return options.permissions!==false;}};
  const adapter={async probe(){return{authenticated:true};},async placeLimit(){called++;if(options.timeout)throw new Error('provider secret must not surface');return{id:'order-a'};},async close(){}};
  const runtime=new LocalTradingAgent({transactionHistory:{record:async()=>{}},brokerBackend:softwareBrokerBackend(()=>now),feeBackend:softwareFeeBackend(()=>now),authority,credentials:{async resolve(){return{};}},journal,factory:()=>adapter,clock:()=>now});
  return{runtime,states,denials,disable(){enabled=false;},count:()=>called};
}
const order=(changes={})=>({id:randomUUID(),market:'BTC/USD',side:'buy',amount:'1',price:'80',...changes});
test('owner and exchange permission checks gate all trading',async()=>{
 for(const options of [{owner:false},{permissions:false}]){const s=setup(options);await assert.rejects(s.runtime.connect(makeGrant(),caller));assert.equal(s.count(),0);}
});
test('reject other accounts/agents, markets, over-limit and malformed orders',async()=>{
 const s=setup();const {connectionId}=await s.runtime.connect(makeGrant(),caller);
 await assert.rejects(s.runtime.limitOrder(connectionId,{...caller,accountId:'other'},order()));
 await assert.rejects(s.runtime.limitOrder(connectionId,{...caller,agentId:'other'},order()));
 for(const changes of [{market:'ETH/USD'},{price:'101'},{amount:'1.01'},{side:'withdraw'},{amount:'NaN'},{amount:'0'},{id:'bad'}])await assert.rejects(s.runtime.limitOrder(connectionId,caller,order(changes)));
 assert.equal(s.count(),0);
});
test('serialize cumulative budgets and reject duplicate intent across connections',async()=>{
 const s=setup(),grant=makeGrant();const a=await s.runtime.connect(grant,caller),b=await s.runtime.connect(grant,caller);
 const first=order();await s.runtime.limitOrder(a.connectionId,caller,first);
 await assert.rejects(s.runtime.limitOrder(b.connectionId,caller,first),/^Error: ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED$/);
 await assert.rejects(s.runtime.limitOrder(b.connectionId,caller,order()),/^Error: ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED$/);
 assert.equal(s.count(),1);
});
test('uncertain results retain reservations and suppress provider errors',async()=>{
 const s=setup({timeout:true}),grant=makeGrant(),{connectionId}=await s.runtime.connect(grant,caller),intent=order();
 await assert.rejects(s.runtime.limitOrder(connectionId,caller,intent),/OUTCOME_UNCERTAIN/);
 await assert.rejects(s.runtime.limitOrder(connectionId,caller,intent),/^Error: ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED$/);
 assert.equal(s.states[0][2],'uncertain');assert.equal(s.count(),1);assert.deepEqual(s.denials,['duplicate']);
});
test('revocation, expiry and immutable grant boundaries',async()=>{
 const s=setup();const expired=makeGrant();expired.expiresAt=now;await assert.rejects(s.runtime.connect(expired,caller));
 const grant=makeGrant(),{connectionId}=await s.runtime.connect(grant,caller);grant.maxNotional='999999';
 await assert.rejects(s.runtime.limitOrder(connectionId,caller,order({price:'101'})));
 s.disable();await assert.rejects(s.runtime.limitOrder(connectionId,caller,order()),/REVOKED/);
 assert.equal(s.count(),0);
});
test('disconnect stops further submissions',async()=>{const s=setup();const {connectionId}=await s.runtime.connect(makeGrant(),caller);await s.runtime.disconnect(connectionId,caller);await assert.rejects(s.runtime.limitOrder(connectionId,caller,order()));});

