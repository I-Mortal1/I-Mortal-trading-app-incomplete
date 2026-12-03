import test from 'node:test';import assert from 'node:assert/strict';import {digest} from '../src/storage.mjs';
const {TeeTradingAdapter}=await import(new URL('tee-trading-adapter.mjs',process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href));
const grant={accountId:'a',ownerDeviceId:'d',exchangeId:'kraken',network:'Exchange account',credentialRef:'binding',bindingHash:'f'.repeat(64),expiresAt:2000};
for(const phase of ['dispatch','result'])for(const kind of ['expiry','rollback','negative','nonfinite'])test(`${kind} before ${phase} blocks protected boundary`,async()=>{
 let ticks=0,calls=0,time=1000;
 const next={expiry:2000,rollback:999,negative:-1,nonfinite:NaN}[kind];
 const clock=()=>{const value=time;if(++ticks===(phase==='dispatch'?2:5))queueMicrotask(()=>time=next);return value;};
 const gateway={verifyCurrentChannel:async()=>true,executeTradingOperation:async(g,c)=>{calls++;return{protocol:'imortal-tee-trading-result-v1',commandDigest:digest(c),result:{id:'order'}};}};
 const a=new TeeTradingAdapter({gateway,grant,binding:grant,clock});
 await assert.rejects(a.placeLimit({}),e=>{assert.equal(e.message,phase==='dispatch'?'TEE_PROTECTED_EXECUTION_REQUIRED':'TEE_PROTECTED_EXECUTION_UNCERTAIN');return true;});assert.equal(calls,phase==='dispatch'?0:1);
});
test('negative initial time cannot reach channel verification',async()=>{let checks=0;const a=new TeeTradingAdapter({gateway:{verifyCurrentChannel:async()=>{checks++;return true;},executeTradingOperation:async()=>assert.fail()},grant,binding:grant,clock:()=>-1});await assert.rejects(a.placeLimit({}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);assert.equal(checks,0);});
