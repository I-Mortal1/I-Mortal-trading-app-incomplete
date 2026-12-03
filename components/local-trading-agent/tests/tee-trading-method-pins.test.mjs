import test from 'node:test';import assert from 'node:assert/strict';import {digest} from '../src/storage.mjs';
const {TeeTradingAdapter}=await import(new URL('tee-trading-adapter.mjs',process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href));
const grant={accountId:'a',ownerDeviceId:'d',exchangeId:'kraken',network:'Exchange account',credentialRef:'binding',bindingHash:'f'.repeat(64),expiresAt:2000};
for(const target of ['verifyCurrentChannel','executeTradingOperation'])for(const phase of ['getter','proxy','verification','execution'])test(`${target} binding during ${phase}`,async()=>{
 let reads=0,replacements=0,calls=0;
 const swap=()=>{gateway[target]=async()=>{replacements++;return true;};};
 let gateway={verifyCurrentChannel:async()=>{if(phase==='verification')swap();return true;},executeTradingOperation:async(g,c)=>{calls++;if(phase==='execution')swap();return {protocol:'imortal-tee-trading-result-v1',commandDigest:digest(c),result:{id:'order'}};}};
 if(phase==='getter')Object.defineProperty(gateway,target,{get(){reads++;return async()=>true;}});
 if(phase==='proxy')gateway=new Proxy(gateway,{getOwnPropertyDescriptor(t,k){reads++;return Reflect.getOwnPropertyDescriptor(t,k);}});
 if(['getter','proxy'].includes(phase))assert.throws(()=>new TeeTradingAdapter({gateway,grant,binding:grant,clock:()=>1000}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);
 else{const a=new TeeTradingAdapter({gateway,grant,binding:grant,clock:()=>1000});await assert.rejects(a.placeLimit({}),e=>{assert.equal(e.message,phase==='execution'?'TEE_PROTECTED_EXECUTION_UNCERTAIN':'TEE_PROTECTED_EXECUTION_REQUIRED');return true;});}
 assert.equal(reads,0);assert.equal(replacements,0);assert.equal(calls,phase==='execution'?1:0);
});
test('inherited class methods preserve private receiver state',async()=>{
 class Gateway{#calls=0;async verifyCurrentChannel(){return this.#calls>=0;}async executeTradingOperation(g,c){this.#calls++;return{protocol:'imortal-tee-trading-result-v1',commandDigest:digest(c),result:{id:'order'}};}get calls(){return this.#calls;}}
 const gateway=new Gateway(),a=new TeeTradingAdapter({gateway,grant,binding:grant,clock:()=>1000});assert.deepEqual(await a.placeLimit({}),{id:'order'});assert.equal(gateway.calls,1);
});
