// I_Mortal unsigned native-port fixtures only; no credentials, files or signer.
import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable,Writable} from 'node:stream';
import {createHash} from 'node:crypto';
import {createModelReceiverLeaseBridge} from '../src/model-receiver-lease-bridge.mjs';
import {serveModelReceiverChannel} from '../src/model-receiver-channel.mjs';
const denied=/^Error: PROTECTED_MODEL_LEASE_REQUIRED$/;
const opaque=()=>Object.freeze(Object.create(null));
const scope=n=>({protocol:'imortal-model-channel-admission-v1',wireSha256:'a'.repeat(64),requestId:n.toString(16).padStart(8,'0')+'-1111-1111-1111-111111111111'});
const flush=()=>new Promise(r=>setImmediate(r));
function fixture(t,releaseNative){
 let admissions=0,releases=0,failAdmission=false;
 const entries=new WeakMap(),leases=[];
 const bridge=createModelReceiverLeaseBridge({clock:()=>100000,
  admitNative:async context=>{admissions++;if(failAdmission)throw Error('SYNTHETIC_PRIVATE');const binding=opaque();entries.set(binding,{context,session:opaque()});return {binding,wireSha256:context.wireSha256,requestId:context.requestId,expiresAt:110000};},
  checkNative:async binding=>{const c=entries.get(binding).context;return {accepted:true,expiresAt:110000,wireSha256:c.wireSha256,requestId:c.requestId};},
  authenticateNative:async binding=>({caller:{accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'},session:entries.get(binding).session}),
  releaseNative:async binding=>{releases++;return releaseNative(binding,releases);}});
 t.after(async()=>{for(const lease of leases)lease.release();await flush();});
 return {bridge,async admit(n){const lease=await bridge.admitMessage(scope(n));leases.push(lease);return lease;},get admissions(){return admissions;},get releases(){return releases;},set failAdmission(v){failAdmission=v;}};
}
test('pending native retirement fences subsequent admission until true acknowledgement',async t=>{
 let settle;const pending=new Promise(r=>settle=r),f=fixture(t,(_,n)=>n===1?pending:true);
 const first=await f.admit(1);assert.equal(first.release(),undefined);
 let completed=false;const next=f.admit(2).then(value=>{completed=true;return value;});
 await flush();assert.equal(f.admissions,1);assert.equal(completed,false);
 settle(true);const second=await next;assert.equal(f.admissions,2);second.release();
});
test('negative retirement acknowledgement latches uncertainty despite later provider recovery',async t=>{
 let recovered=false;const f=fixture(t,()=>recovered);
 (await f.admit(1)).release();await flush();await assert.rejects(f.admit(2),denied);
 recovered=true;await assert.rejects(f.admit(3),denied);assert.equal(f.admissions,1);
});
test('throwing retirement rejects future admission with only the fixed public error',async t=>{
 const f=fixture(t,()=>{throw Error('SYNTHETIC_PRIVATE_NATIVE_DETAIL');});
 (await f.admit(1)).release();await flush();await assert.rejects(f.admit(2),denied);assert.equal(f.admissions,1);
});
test('truthy nonboolean acknowledgement cannot free the retirement fence',async t=>{
 for(const result of [undefined,1,'true',{}]){
  const f=fixture(t,()=>result);(await f.admit(1)).release();await flush();
  await assert.rejects(f.admit(2),denied);assert.equal(f.admissions,1);
 }
});
test('retirement deadline denies and a late true acknowledgement cannot reopen bridge',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 let settle;const pending=new Promise(r=>settle=r),f=fixture(t,()=>pending);
 (await f.admit(1)).release();const next=f.admit(2);next.catch(()=>{});await flush();
 t.mock.timers.tick(15001);await assert.rejects(next,denied);settle(true);await flush();
 await assert.rejects(f.admit(3),denied);assert.equal(f.admissions,1);
});
test('local peer is unusable immediately while native retirement is pending',async t=>{
 let settle;const pending=new Promise(r=>settle=r),f=fixture(t,()=>pending),lease=await f.admit(1);
 lease.release();await assert.rejects(f.bridge.authenticatePeer(lease.peer),denied);
 settle(true);await flush();assert.equal(f.releases,1);
});
test('failed native admission with no cleanup handle cannot start another native operation',async t=>{
 const f=fixture(t,()=>true);f.failAdmission=true;await assert.rejects(f.admit(1),denied);
 f.failAdmission=false;await assert.rejects(f.admit(2),denied);assert.equal(f.admissions,1);
});
test('independently admitted live leases remain usable when no retirement is pending',async t=>{
 const f=fixture(t,()=>true),a=await f.admit(1),b=await f.admit(2);
 assert.equal(f.admissions,2);assert.equal(f.releases,0);
 assert.equal((await f.bridge.authenticatePeer(a.peer)).caller.accountId,'account');
 assert.equal((await f.bridge.authenticatePeer(b.peer)).caller.accountId,'account');
});
test('uncertain retirement also denies current authority checks on sibling leases',async t=>{
 const f=fixture(t,()=>false),a=await f.admit(1),b=await f.admit(2);
 a.release();await flush();await assert.rejects(f.bridge.authenticatePeer(b.peer),denied);
 await assert.rejects(f.admit(3),denied);assert.equal(f.admissions,2);
});
test('pending retirement has a bounded admission wait queue without blocking valid recovery',async t=>{
 let settle;const pending=new Promise(r=>settle=r),f=fixture(t,(_,n)=>n===1?pending:true);
 (await f.admit(1)).release();const requests=Array.from({length:32},(_,n)=>f.admit(n+2));
 for(const request of requests)request.catch(()=>{});
 await flush();await assert.rejects(f.admit(100),denied);assert.equal(f.admissions,1);
 settle(true);assert.equal((await Promise.all(requests)).length,32);assert.equal(f.admissions,33);
});
test('real channel plus lease bridge preserves sequential requests after native acknowledgement',{timeout:2000},async t=>{
 t.mock.method(Date,'now',()=>100000);
 let settle,entered;const pending=new Promise(r=>settle=r),releasing=new Promise(r=>entered=r);
 t.after(()=>settle(true));
 const f=fixture(t,(_,n)=>{if(n===1){entered();return pending;}return true;});
 const request='public fixture',commands=[1,2].map(n=>({protocol:'imortal-model-completion-command-v1',requestId:scope(n).requestId,requestDigest:createHash('sha256').update(request).digest('hex'),request}));
 let writes='';const input=Readable.from([Buffer.from(commands.map(c=>JSON.stringify(c)+'\n').join(''))]);
 const output=new Writable({write(bytes,_,done){writes+=bytes.toString();done();}});
 const operation=serveModelReceiverChannel({input,output,admitMessage:f.bridge.admitMessage,receive:async(peer,wire)=>{
  const command=JSON.parse(wire),auth=await f.bridge.authenticatePeer(peer);
  assert.equal(await f.bridge.verifyCurrentChannel(peer,auth.caller,command),true);
  return {protocol:'imortal-model-completion-result-v1',requestId:command.requestId,requestDigest:command.requestDigest,caller:auth.caller,data:{publicResult:true}};
 }});
 operation.catch(()=>{});await releasing;await flush();assert.equal(f.admissions,1);
 settle(true);assert.equal((await operation).completed,2);assert.equal(f.admissions,2);
 assert.equal(writes.trim().split('\n').length,2);
});
