// I_Mortal local cache lifecycle only. Registry and signature checks are mocked.
import {mock,test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
mock.module('node:crypto',{namedExports:{createHash,randomBytes,verify:()=>true}});
mock.module('../src/storage.mjs',{namedExports:{canonical:value=>JSON.stringify(value,Object.keys(value).sort())}});
mock.module('../src/trading-approval-key.mjs',{namedExports:{verifiedTradingApprovalKey:async host=>host.publicApprovalFixture()}});
const {DeviceTradingEnrollment}=await import('../src/device-enrollment.mjs');
const caller={accountId:'public-account',agentId:'public-agent',sessionId:'public-session-label',ownerDeviceId:'device'};
function fixture(){
 let gate=null,registry=0,proofs=0,writes=0,onClock=null,manager,now=1700000000000;
 async function pause(stage){if(gate?.stage===stage){const current=gate;gate=null;current.enter();await current.wait;}}
 const host={verifiedOwner:async()=>({}),publicApprovalFixture:async()=>{await pause(++registry%2?'registry-first':'registry-second');return {keyFingerprint:'a'.repeat(64),publicKey:'PUBLIC_FIXTURE_ONLY'};},
  proveTradingDevicePossession:async()=>{proofs++;await pause('proof');return Buffer.alloc(64);},prepareCredentialProtection:async()=>{await pause('protection');}};
 manager=new DeviceTradingEnrollment({nativeHost:host,ownerDeviceId:'device',store:{registerTradingDevice(){writes++;}},clock:()=>{const action=onClock;onClock=null;action?.();return now;}});
 return {manager,host,counts:()=>({proofs,writes}),time(value){now=value;},clockClear(){onClock=()=>manager.clear();},arm(stage){let enter,release;const entered=new Promise(resolve=>enter=resolve),wait=new Promise(resolve=>release=resolve);gate={stage,enter,wait};return {entered,release};}};
}
for(const stage of ['registry-first','proof','registry-second','protection'])test('clear during '+stage+' cannot republish device enrollment',async()=>{
 const f=fixture(),gate=f.arm(stage),pending=f.manager.initialize(caller);pending.catch(()=>{});
 await gate.entered;f.manager.clear();gate.release();await assert.rejects(pending,/DEVICE_ENROLLMENT_REQUIRED/);
 assert.equal(f.counts().writes,stage==='protection'?1:0);
});
test('clock clear cannot return a captured cached enrollment',async()=>{
 const f=fixture();await f.manager.initialize(caller);f.clockClear();await assert.rejects(f.manager.initialize(caller),/DEVICE_ENROLLMENT_REQUIRED/);
});
test('clock clear after protection cannot populate the cache',async()=>{
 const f=fixture();f.host.prepareCredentialProtection=async()=>f.clockClear();await assert.rejects(f.manager.initialize(caller),/DEVICE_ENROLLMENT_REQUIRED/);
});
test('new explicit enrollment after clear performs a new proof',async()=>{
 const f=fixture();await f.manager.initialize(caller);f.manager.clear();await f.manager.initialize(caller);assert.equal(f.counts().proofs,2);
});
test('clock rollback cannot reuse a cached readiness result',async()=>{
 const f=fixture();await f.manager.initialize(caller);f.time(1699999999999);await assert.rejects(f.manager.initialize(caller),/DEVICE_ENROLLMENT_REQUIRED/);
});
test('invalid or overflowing clock values deny before possession proof',async()=>{
 for(const value of [NaN,Infinity,-1,1.5,Number.MAX_SAFE_INTEGER-299999]){const f=fixture();f.time(value);await assert.rejects(f.manager.initialize(caller),/DEVICE_ENROLLMENT_REQUIRED/);assert.equal(f.counts().proofs,0);}
});
test('retired enrollment cannot be reactivated by clear or a new caller',async()=>{
 const f=fixture();f.manager.retire();f.manager.clear();await assert.rejects(f.manager.initialize(caller),/DEVICE_ENROLLMENT_REQUIRED/);assert.equal(f.counts().proofs,0);assert.equal(f.counts().writes,0);
});
