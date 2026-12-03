// I_Mortal public in-memory fixtures; credential/provider ports must stay unused.
import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable,Writable} from 'node:stream';
import {createHash} from 'node:crypto';
import {createModelReceiverPrincipalBinding} from '../src/model-receiver-principal-binding.mjs';
import {serveModelReceiverChannel} from '../src/model-receiver-channel.mjs';
const opaque=()=>Object.freeze(Object.create(null));
const denied=/^Error: PROTECTED_MODEL_PRINCIPAL_REQUIRED$/;
const flush=()=>new Promise(r=>setImmediate(r));
function command(n=1){const request='public fixture';return {protocol:'imortal-model-completion-command-v1',requestId:n.toString(16).padStart(8,'0')+'-1111-1111-1111-111111111111',requestDigest:createHash('sha256').update(request).digest('hex'),request};}
const context=c=>({protocol:'imortal-model-channel-admission-v1',requestId:c.requestId,wireSha256:createHash('sha256').update(JSON.stringify(c)).digest('hex')});
function fixture(t,release=()=>{}){
 const records=new WeakMap(),leases=[];let admissions=0,releases=0,credentials=0,egress=0,badWire=false,onAdmission=x=>x;
 const bridge={
  admitMessage:async c=>{admissions++;const peer=opaque();records.set(peer,opaque());return onAdmission({peer,wireSha256:badWire?'0'.repeat(64):c.wireSha256,expiresAt:Date.now()+10000,release(){releases++;return release();}});},
  authenticatePeer:async peer=>({caller:{accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'},session:records.get(peer)}),
  verifyCurrentChannel:async()=>true,authorizeSession:async()=>true};
 const principal=createModelReceiverPrincipalBinding({bridge,clock:()=>Date.now(),model:'public-fixture',privacy:'private',
  resolveCredential:async()=>{credentials++;throw Error('UNUSED_PRIVATE_PORT');},fetchImpl:async()=>{egress++;throw Error('UNUSED_PROVIDER_PORT');}});
 t.after(async()=>{for(const lease of leases){try{lease.release();}catch(error){assert.match(String(error),denied);}}await flush();assert.equal(credentials,0);assert.equal(egress,0);});
 return {principal,async admit(n=1){const lease=await principal.admitMessage(context(command(n)));leases.push(lease);return lease;},set badWire(v){badWire=v;},set onAdmission(v){onAdmission=v;},get admissions(){return admissions;},get releases(){return releases;}};
}
test('healthy synchronous release preserves next admission and remains exactly once',async t=>{
 const f=fixture(t),first=await f.admit();first.release();first.release();assert.equal(f.releases,1);
 const second=await f.admit(2);assert.equal((await f.principal.authenticatePeer(second.peer)).caller.accountId,'account');
});
test('throwing release surfaces only fixed failure and blocks future bridge admission',async t=>{
 const f=fixture(t,()=>{throw Error('SYNTHETIC_PRIVATE_RETIREMENT_DETAIL');}),lease=await f.admit();
 assert.throws(()=>lease.release(),denied);await assert.rejects(f.admit(2),denied);assert.equal(f.admissions,1);assert.equal(f.releases,1);
});
test('nonvoid local release is not normalized to successful retirement',async t=>{
 for(const value of [true,false,null,1]){
  const f=fixture(t,()=>value),lease=await f.admit();assert.throws(()=>lease.release(),denied);
  await assert.rejects(f.admit(2),denied);assert.equal(f.admissions,1);
 }
});
test('rejected asynchronous local release is handled and cannot admit another peer',async t=>{
 const f=fixture(t,()=>Promise.reject(Error('SYNTHETIC_PRIVATE'))),lease=await f.admit();
 assert.throws(()=>lease.release(),denied);await flush();await assert.rejects(f.admit(2),denied);assert.equal(f.releases,1);
});
test('thenable getter is not invoked by retirement handling',async t=>{
 let reads=0;const f=fixture(t,()=>Object.defineProperty({},'then',{get(){reads++;throw Error('UNUSED');}})),lease=await f.admit();
 assert.throws(()=>lease.release(),denied);assert.equal(reads,0);
});
test('cleanup failure on malformed admission fences later admission',async t=>{
 const f=fixture(t,()=>{throw Error('SYNTHETIC_PRIVATE');});f.badWire=true;
 await assert.rejects(f.admit(),denied);f.badWire=false;await assert.rejects(f.admit(2),denied);assert.equal(f.admissions,1);assert.equal(f.releases,1);
});
test('timer-triggered retirement failure latches denial without throwing from timer',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 const f=fixture(t,()=>{throw Error('SYNTHETIC_PRIVATE');});await f.admit();
 assert.doesNotThrow(()=>t.mock.timers.tick(10001));await assert.rejects(f.admit(2),denied);assert.equal(f.releases,1);
});
test('real channel observes principal release failure before processing another frame',async t=>{
 const f=fixture(t,()=>{throw Error('SYNTHETIC_PRIVATE');});let writes='';
 const input=Readable.from([Buffer.from([command(1),command(2)].map(c=>JSON.stringify(c)+'\n').join(''))]);
 const output=new Writable({write(bytes,_,done){writes+=bytes.toString();done();}});
 await assert.rejects(serveModelReceiverChannel({input,output,admitMessage:f.principal.admitMessage,receive:async(peer,wire)=>{
  const c=JSON.parse(wire),auth=await f.principal.authenticatePeer(peer);
  assert.equal(await f.principal.verifyCurrentChannel(peer,auth.caller,c),true);
  return {protocol:'imortal-model-completion-result-v1',requestId:c.requestId,requestDigest:c.requestDigest,caller:auth.caller,data:{publicResult:true}};
 }}),/^Error: PROTECTED_MODEL_CHANNEL_REQUIRED$/);
 assert.equal(f.admissions,1);assert.equal(f.releases,1);assert.ok(!writes.includes('SYNTHETIC_PRIVATE'));
});
test('unexpected admission field still retires uniquely owned peer and permits clean recovery',async t=>{
 const f=fixture(t);f.onAdmission=x=>({...x,unexpected:'public fixture'});
 await assert.rejects(f.admit(),denied);assert.equal(f.releases,1);
 f.onAdmission=x=>x;const lease=await f.admit(2);lease.release();assert.equal(f.releases,2);
});
test('unrelated metadata accessor is never invoked and owned cleanup still runs',async t=>{
 let reads=0;const f=fixture(t);f.onAdmission=x=>Object.defineProperty(x,'wireSha256',{enumerable:true,get(){reads++;throw Error('UNUSED');}});
 await assert.rejects(f.admit(),denied);assert.equal(reads,0);assert.equal(f.releases,1);
});
test('release accessor cannot be claimed or called and unknown ownership blocks retry',async t=>{
 let reads=0;const f=fixture(t);f.onAdmission=x=>Object.defineProperty(x,'release',{enumerable:true,get(){reads++;throw Error('UNUSED');}});
 await assert.rejects(f.admit(),denied);f.onAdmission=x=>x;await assert.rejects(f.admit(2),denied);
 assert.equal(reads,0);assert.equal(f.releases,0);assert.equal(f.admissions,1);
});
test('missing peer identity never authorizes a cleanup callback or subsequent admission',async t=>{
 const f=fixture(t);f.onAdmission=x=>{delete x.peer;return x;};
 await assert.rejects(f.admit(),denied);f.onAdmission=x=>x;await assert.rejects(f.admit(2),denied);
 assert.equal(f.releases,0);assert.equal(f.admissions,1);
});
test('replayed live peer is never released as the new request owns it',async t=>{
 const f=fixture(t);let saved;f.onAdmission=x=>{saved=x;return x;};const original=await f.admit();
 f.onAdmission=()=>saved;await assert.rejects(f.admit(2),denied);assert.equal(f.releases,0);
 assert.throws(()=>original.release(),denied);assert.equal(f.releases,1);
});
test('peer from previously cleaned malformed admission cannot be claimed twice',async t=>{
 const f=fixture(t);let saved;f.onAdmission=x=>{saved={...x,unexpected:'public fixture'};return saved;};
 await assert.rejects(f.admit(),denied);assert.equal(f.releases,1);
 f.onAdmission=()=>saved;await assert.rejects(f.admit(2),denied);assert.equal(f.releases,1);
 await assert.rejects(f.admit(3),denied);assert.equal(f.admissions,2);
});
