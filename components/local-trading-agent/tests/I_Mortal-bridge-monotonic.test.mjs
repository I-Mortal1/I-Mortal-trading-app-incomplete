// I_Mortal public native-port and synthetic clock fixtures only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {createModelReceiverLeaseBridge} from '../src/model-receiver-lease-bridge.mjs';
const denied=/^Error: PROTECTED_MODEL_LEASE_REQUIRED$/;
const opaque=()=>Object.freeze(Object.create(null));
const scope=n=>({protocol:'imortal-model-channel-admission-v1',wireSha256:'a'.repeat(64),requestId:n.toString(16).padStart(8,'0')+'-1111-1111-1111-111111111111'});
const flush=()=>new Promise(r=>setImmediate(r));
function fixture(t){
 let wall=100000,tick=100,admissions=0,releases=0,expiresAt=110000;
 let onAdmit=()=>{},onCheck=()=>{},onAuth=()=>{},onRelease=()=>true;
 t.mock.method(performance,'now',()=>tick);
 const entries=new WeakMap(),leases=[];
 const bridge=createModelReceiverLeaseBridge({clock:()=>wall,
  admitNative:async c=>{admissions++;await onAdmit();const binding=opaque();entries.set(binding,{context:c,session:opaque()});return {binding,wireSha256:c.wireSha256,requestId:c.requestId,expiresAt};},
  checkNative:async b=>{const c=entries.get(b).context;await onCheck();return {accepted:true,wireSha256:c.wireSha256,requestId:c.requestId,expiresAt};},
  authenticateNative:async b=>{const session=entries.get(b).session;await onAuth();return {caller:{accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'},session};},
  releaseNative:async()=>{releases++;return onRelease();}});
 t.after(async()=>{for(const lease of leases)lease.release();await flush();});
 return {bridge,async admit(n=1){const lease=await bridge.admitMessage(scope(n));leases.push(lease);return lease;},
  set tick(v){tick=v;},set wall(v){wall=v;},set expiry(v){expiresAt=v;},set onAdmit(v){onAdmit=v;},set onCheck(v){onCheck=v;},set onAuth(v){onAuth=v;},set onRelease(v){onRelease=v;},
  get admissions(){return admissions;},get releases(){return releases;}};
}
test('stable clocks preserve native admission and current checks',async t=>{
 const f=fixture(t),lease=await f.admit();assert.equal((await f.bridge.authenticatePeer(lease.peer)).caller.accountId,'account');
 lease.release();await flush();assert.equal(f.releases,1);
});
test('acquisition elapsed deadline rejects despite frozen wall clock and delayed timer delivery',async t=>{
 const f=fixture(t);f.onAdmit=()=>{f.tick=15101;};await assert.rejects(f.admit(),denied);await flush();assert.equal(f.releases,1);
});
test('current result after elapsed lease expiry is denied with frozen wall clock',async t=>{
 const f=fixture(t),lease=await f.admit();f.onCheck=()=>{f.tick=10101;};
 await assert.rejects(f.bridge.authenticatePeer(lease.peer),denied);await flush();assert.equal(f.releases,1);
});
test('native identity after elapsed lease expiry is not published',async t=>{
 const f=fixture(t),lease=await f.admit();f.onAuth=()=>{f.tick=10101;};
 await assert.rejects(f.bridge.authenticatePeer(lease.peer),denied);await flush();assert.equal(f.releases,1);
});
test('invalid initial monotonic readings cannot invoke a native port',async t=>{
 const f=fixture(t);
 for(const value of [NaN,Infinity,-1]){f.tick=value;await assert.rejects(f.admit(),denied);}
 assert.equal(f.admissions,0);assert.equal(f.releases,0);
});
test('monotonic rollback invalidates an admitted peer',async t=>{
 const f=fixture(t),lease=await f.admit();f.tick=99;
 await assert.rejects(f.bridge.authenticatePeer(lease.peer),denied);await flush();assert.equal(f.releases,1);
});
test('shortened native lease cannot restart elapsed lifetime from receipt time',async t=>{
 const f=fixture(t),lease=await f.admit();f.tick=2100;f.expiry=101000;
 await assert.rejects(f.bridge.authenticatePeer(lease.peer),denied);await flush();assert.equal(f.releases,1);
});
test('retirement acknowledgement after elapsed drain deadline cannot admit a new request',async t=>{
 const f=fixture(t),lease=await f.admit();let finish;
 const pending=new Promise(r=>finish=r);f.onRelease=()=>pending;lease.release();await flush();
 const admission=f.admit(2);admission.catch(()=>{});await flush();f.tick=15101;finish(true);
 await assert.rejects(admission,denied);assert.equal(f.admissions,1);
});
