// I_Mortal unsigned in-memory native ports; no files, credentials or signer.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createModelReceiverLeaseBridge} from '../src/model-receiver-lease-bridge.mjs';
const opaque=()=>Object.freeze(Object.create(null));
const denied=/^Error: PROTECTED_MODEL_LEASE_REQUIRED$/;
const context=n=>({protocol:'imortal-model-channel-admission-v1',wireSha256:'a'.repeat(64),requestId:n.toString(16).padStart(8,'0')+'-1111-1111-1111-111111111111'});
const flush=()=>new Promise(r=>setImmediate(r));
function fixture(t,{signal=null,beforeAdmit=async()=>{},beforeCheck=async()=>{},beforeAuth=async()=>{},release=async()=>true}={}){
 const entries=new WeakMap(),leases=[];let admissions=0,checks=0,releases=0;
 const ports={clock:()=>100000,signal,
  admitNative:async c=>{admissions++;await beforeAdmit();const binding=opaque();entries.set(binding,{context:c,session:opaque()});return {binding,wireSha256:c.wireSha256,requestId:c.requestId,expiresAt:110000};},
  checkNative:async b=>{checks++;const c=entries.get(b).context;await beforeCheck();return {accepted:true,wireSha256:c.wireSha256,requestId:c.requestId,expiresAt:110000};},
  authenticateNative:async b=>{const session=entries.get(b).session;await beforeAuth();return {caller:{accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'},session};},
  releaseNative:async b=>{releases++;return release(b);}};
 const bridge=createModelReceiverLeaseBridge(ports);
 t.after(async()=>{for(const lease of leases)lease.release();await flush();});
 return {bridge,ports,async admit(n){const lease=await bridge.admitMessage(context(n));leases.push(lease);return lease;},get admissions(){return admissions;},get releases(){return releases;},get checks(){return checks;}};
}
test('trusted signal preserves exact public four-method interface and healthy flow',async t=>{
 const controller=new AbortController(),f=fixture(t,{signal:controller.signal}),lease=await f.admit(1);
 assert.deepEqual(Object.keys(f.bridge).sort(),['admitMessage','authenticatePeer','authorizeSession','verifyCurrentChannel'].sort());
 assert.equal((await f.bridge.authenticatePeer(lease.peer)).caller.accountId,'account');
 lease.release();await flush();assert.equal(f.releases,1);
});
test('pre-aborted owner never invokes native acquisition',async t=>{
 const controller=new AbortController();controller.abort();const f=fixture(t,{signal:controller.signal});
 await assert.rejects(f.admit(1),denied);assert.equal(f.admissions,0);
});
test('owner abort retires every peer once and invalidates session authorization',async t=>{
 const controller=new AbortController(),f=fixture(t,{signal:controller.signal}),a=await f.admit(1),b=await f.admit(2);
 const auth=await f.bridge.authenticatePeer(a.peer);controller.abort();controller.abort();
 await assert.rejects(f.bridge.authenticatePeer(a.peer),denied);await assert.rejects(f.bridge.authenticatePeer(b.peer),denied);
 await assert.rejects(f.bridge.authorizeSession(auth.session),denied);await assert.rejects(f.admit(3),denied);
 a.release();b.release();await flush();assert.equal(f.releases,2);assert.equal(f.admissions,2);
});
test('late native acquisition after abort is cleaned without publishing peer',async t=>{
 let entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r),controller=new AbortController();
 const f=fixture(t,{signal:controller.signal,beforeAdmit:async()=>{entered();await pending;}});
 const admission=f.admit(1);admission.catch(()=>{});await ready;controller.abort();finish();
 await assert.rejects(admission,denied);await flush();assert.equal(f.checks,0);assert.equal(f.releases,1);
});
test('late authentication check cannot revive peer after owner abort',async t=>{
 let defer=false,entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r),controller=new AbortController();
 const f=fixture(t,{signal:controller.signal,beforeCheck:async()=>{if(defer){entered();await pending;}}}),lease=await f.admit(1);
 defer=true;const auth=f.bridge.authenticatePeer(lease.peer);auth.catch(()=>{});await ready;controller.abort();finish();
 await assert.rejects(auth,denied);await flush();assert.equal(f.releases,1);
});
test('abort during native retirement does not double release or reopen after true acknowledgement',async t=>{
 let finish;const pending=new Promise(r=>finish=r),controller=new AbortController(),f=fixture(t,{signal:controller.signal,release:()=>pending});
 (await f.admit(1)).release();await flush();controller.abort();finish(true);await flush();
 await assert.rejects(f.admit(2),denied);assert.equal(f.releases,1);assert.equal(f.admissions,1);
});
test('abort promptly rejects admissions waiting on native retirement without waiting for acknowledgement',async t=>{
 let finish;const pending=new Promise(r=>finish=r),controller=new AbortController(),f=fixture(t,{signal:controller.signal,release:()=>pending});
 (await f.admit(1)).release();await flush();const next=f.admit(2);next.catch(()=>{});await flush();
 controller.abort();await assert.rejects(next,denied);assert.equal(f.admissions,1);
 finish(true);await flush();await assert.rejects(f.admit(3),denied);assert.equal(f.releases,1);
});
test('closing one owner leaves separately composed healthy owner usable',async t=>{
 const controller=new AbortController(),a=fixture(t,{signal:controller.signal}),b=fixture(t);
 (await a.admit(1));controller.abort();const lease=await b.admit(2);
 assert.equal((await b.bridge.authenticatePeer(lease.peer)).caller.accountId,'account');await assert.rejects(a.admit(3),denied);
});
test('invalid signal or added callback field cannot extend trusted option schema',async t=>{
 const f=fixture(t);
 for(const signal of [{aborted:false},'public-fixture',new Proxy(new AbortController().signal,{})])
  assert.throws(()=>createModelReceiverLeaseBridge({...f.ports,signal}),denied);
 assert.throws(()=>createModelReceiverLeaseBridge({...f.ports,runShell:()=>{}}),denied);
});
test('owner abort rejects in-flight acquisition before native reply, then cleans late binding once',{timeout:2000},async t=>{
 let entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r),controller=new AbortController();
 const f=fixture(t,{signal:controller.signal,beforeAdmit:async()=>{entered();await pending;}});
 const admission=f.admit(1);admission.catch(()=>{});await ready;controller.abort();
 await assert.rejects(admission,denied);assert.equal(f.releases,0);
 finish();await flush();assert.equal(f.releases,1);assert.equal(f.checks,0);
 await assert.rejects(f.admit(2),denied);assert.equal(f.admissions,1);
});
test('late native acquisition rejection is handled after cancelled caller has returned',{timeout:2000},async t=>{
 let entered,reject;const ready=new Promise(r=>entered=r),pending=new Promise((_,r)=>reject=r),controller=new AbortController();
 const f=fixture(t,{signal:controller.signal,beforeAdmit:async()=>{entered();await pending;}});
 const admission=f.admit(1);admission.catch(()=>{});await ready;controller.abort();await assert.rejects(admission,denied);
 reject(Error('SYNTHETIC_PRIVATE_NATIVE_DETAIL'));await flush();assert.equal(f.releases,0);
 await assert.rejects(f.admit(2),denied);assert.equal(f.admissions,1);
});
test('current-check wait rejects on owner abort before native result arrives',{timeout:2000},async t=>{
 let defer=false,entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r),controller=new AbortController();
 const f=fixture(t,{signal:controller.signal,beforeCheck:async()=>{if(defer){entered();await pending;}}}),lease=await f.admit(1);
 defer=true;const check=f.bridge.authenticatePeer(lease.peer);check.catch(()=>{});await ready;controller.abort();
 await assert.rejects(check,denied);finish();await flush();assert.equal(f.releases,1);
});
test('authentication wait rejects on owner abort before native identity arrives',{timeout:2000},async t=>{
 let defer=false,entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r),controller=new AbortController();
 const f=fixture(t,{signal:controller.signal,beforeAuth:async()=>{if(defer){entered();await pending;}}}),lease=await f.admit(1);
 defer=true;const auth=f.bridge.authenticatePeer(lease.peer);auth.catch(()=>{});await ready;controller.abort();
 await assert.rejects(auth,denied);finish();await flush();assert.equal(f.releases,1);
});
test('native acquisition deadline rejects without owner abort and cleans a late binding',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 let entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r);
 const f=fixture(t,{beforeAdmit:async()=>{entered();await pending;}}),admission=f.admit(1);admission.catch(()=>{});
 await ready;t.mock.timers.tick(15001);await assert.rejects(admission,denied);assert.equal(f.releases,0);
 finish();await flush();assert.equal(f.releases,1);await assert.rejects(f.admit(2),denied);
});
test('unresponsive current-check caller stops waiting at lease deadline',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 let defer=false,entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r);
 const f=fixture(t,{beforeCheck:async()=>{if(defer){entered();await pending;}}}),lease=await f.admit(1);
 defer=true;const checking=f.bridge.authenticatePeer(lease.peer);checking.catch(()=>{});await ready;
 t.mock.timers.tick(10001);await assert.rejects(checking,denied);finish();await flush();assert.equal(f.releases,1);
});
test('unresponsive authentication caller stops waiting at lease deadline',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 let defer=false,entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r);
 const f=fixture(t,{beforeAuth:async()=>{if(defer){entered();await pending;}}}),lease=await f.admit(1);
 defer=true;const authentication=f.bridge.authenticatePeer(lease.peer);authentication.catch(()=>{});await ready;
 t.mock.timers.tick(10001);await assert.rejects(authentication,denied);finish();await flush();assert.equal(f.releases,1);
});
test('unresolved native port calls have a separate cap and overflow never invokes another port',{timeout:2000},async t=>{
 let defer=false,count=0,entered,finish;const ready=new Promise(r=>entered=r),pending=new Promise(r=>finish=r);
 const f=fixture(t,{beforeCheck:async()=>{if(defer){if(++count===32)entered();await pending;}}}),lease=await f.admit(1);
 const baseline=f.checks;defer=true;
 const requests=Array.from({length:32},()=>f.bridge.authenticatePeer(lease.peer));for(const request of requests)request.catch(()=>{});
 await ready;await assert.rejects(f.bridge.authenticatePeer(lease.peer),denied);assert.equal(f.checks-baseline,32);
 finish();assert.ok((await Promise.allSettled(requests)).every(r=>r.status==='rejected'));await flush();assert.equal(f.releases,1);
});
