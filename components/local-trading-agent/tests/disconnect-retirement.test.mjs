// I_Mortal inert lifecycle fixtures. Mock authorization is NOT custody evidence.
import {test,mock} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
let monitorFailure=false,monitorCalls=0;
mock.module('../src/agent-order-monitor.mjs',{namedExports:{AgentOrderMonitor:class{
 start(){} close(){monitorCalls++;if(monitorFailure)throw {get message(){throw Error('must not read');}};}
}}});
mock.module('../src/platform-trade-fee-gate.mjs',{namedExports:{PlatformTradeFeeGate:class{async check(){}}}});
mock.module('../src/storage.mjs',{namedExports:{digest:()=> 'public-fixture-digest'}});
const {LocalTradingAgent}=await import('../src/runtime.mjs');
const caller={accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device'};
const uncertain=error=>error.message==='TEE_PROTECTED_EXECUTION_UNCERTAIN';
async function fixture(close=async()=>{}){
 monitorFailure=false;monitorCalls=0;
 const adapter={probe:async()=>{},close};
 const runtime=new LocalTradingAgent({authority:{verifyGrant:async()=>true,verifyExchangePermissions:async()=>true},credentials:{resolve:async()=>({})},journal:{reserve:async()=>{},record:async()=>{}},factory:async()=>adapter,clock:()=>1000});
 const grant={...caller,id:'public-grant',ownerDeviceId:'public-device',exchangeId:'public-venue',network:'public-network',market:'A/B',credentialRef:'public-reference',expiresAt:61000,kind:'limit-order',mode:'live',maxAmount:'1',maxNotional:'2',maxTotalNotional:'2'};
 const {connectionId}=await runtime.connect(grant,caller);
 return {runtime,connectionId};
}
test('monitor failure cannot skip adapter close or retain local authority',async()=>{
 let closes=0;const {runtime,connectionId}=await fixture(async()=>{closes++;});monitorFailure=true;
 await assert.rejects(runtime.disconnect(connectionId,caller),uncertain);
 assert.equal(closes,1);assert.equal(monitorCalls,1);
 await assert.rejects(runtime.disconnect(connectionId,caller),/UNKNOWN_AGENT_CONNECTION/);assert.equal(closes,1);
});
test('adapter rejection is sanitized without reading diagnostic accessors',async()=>{
 let reads=0;const {runtime,connectionId}=await fixture(async()=>{throw {get message(){reads++;throw Error('must not read');},get stack(){reads++;throw Error('must not read');}};});
 await assert.rejects(runtime.disconnect(connectionId,caller),uncertain);assert.equal(reads,0);
 await assert.rejects(runtime.disconnect(connectionId,caller),/UNKNOWN_AGENT_CONNECTION/);
});
test('wrong account cannot retire or close another connection',async()=>{
 let closes=0;const {runtime,connectionId}=await fixture(async()=>{closes++;});
 await assert.rejects(runtime.disconnect(connectionId,{...caller,accountId:'other-account'}),/UNKNOWN_AGENT_CONNECTION/);
 assert.equal(closes,0);assert.equal(monitorCalls,0);assert.deepEqual(await runtime.disconnect(connectionId,caller),{connected:false});assert.equal(closes,1);
});
test('pending disconnect already denies repeat cleanup and times out locally',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});let release,closes=0;
 const gate=new Promise(resolve=>{release=resolve;});const {runtime,connectionId}=await fixture(()=>{closes++;return gate;});
 const pending=runtime.disconnect(connectionId,caller),denial=assert.rejects(pending,uncertain);
 await assert.rejects(runtime.disconnect(connectionId,caller),/UNKNOWN_AGENT_CONNECTION/);
 context.mock.timers.tick(5000);await denial;release();await Promise.resolve();assert.equal(closes,1);
});
test('service source authenticates ownership before retiring and entering runtime cleanup',async()=>{
 const source=await readFile(new URL('../src/service.mjs',import.meta.url),'utf8');
 const part=source.split('async disconnect(session,connectionId){')[1].split('async revoke(')[0];
 assert(part.indexOf('await this.#executionCaller(')<part.indexOf('const entry='));
 assert(part.indexOf("throw Error('UNKNOWN_AGENT_CONNECTION')")<part.indexOf('this.#connections.delete(connectionId)'));
 assert(part.includes('retire:[()=>{this.#connections.delete(connectionId);}]'));
 assert(part.includes('disconnect:()=>[()=>this.#runtime.disconnect(connectionId,caller)]'));
 assert(part.includes('return {connected:false}'));
});
