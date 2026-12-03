import test from 'node:test';import assert from 'node:assert/strict';import {digest} from '../src/storage.mjs';
const {TeeTradingAdapter}=await import(new URL('tee-trading-adapter.mjs',process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href));
const grant={accountId:'a',ownerDeviceId:'d',exchangeId:'kraken',network:'Exchange account',credentialRef:'binding',bindingHash:'f'.repeat(64),expiresAt:2000};
for(const phase of ['before-dispatch','before-result'])test(`close queued ${phase} blocks protected boundary`,async()=>{
 let ticks=0,calls=0,closed=false,adapter;
 const clock=()=>{if(++ticks===(phase==='before-dispatch'?2:4))queueMicrotask(()=>{closed=true;void adapter.close();});return 1000;};
 const gateway={verifyCurrentChannel:async()=>true,executeTradingOperation:async(g,c)=>{calls++;return{protocol:'imortal-tee-trading-result-v1',commandDigest:digest(c),result:{id:'order'}};}};
 adapter=new TeeTradingAdapter({gateway,grant,binding:grant,clock});
 await assert.rejects(adapter.placeLimit({}),e=>{assert.equal(e.message,phase==='before-dispatch'?'TEE_PROTECTED_EXECUTION_REQUIRED':'TEE_PROTECTED_EXECUTION_UNCERTAIN');return true;});
 assert(closed);assert.equal(calls,phase==='before-dispatch'?0:1);
 await assert.rejects(adapter.placeLimit({}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);assert.equal(calls,phase==='before-dispatch'?0:1);
});
