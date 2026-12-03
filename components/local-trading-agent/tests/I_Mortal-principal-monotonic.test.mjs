// I_Mortal unsigned public native-port fixtures. No credential or provider use.
import test from 'node:test';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {createHash} from 'node:crypto';
import {createModelReceiverPrincipalBinding} from '../src/model-receiver-principal-binding.mjs';
import {createModelReceiverLeaseBridge} from '../src/model-receiver-lease-bridge.mjs';
const denied=/^Error: PROTECTED_MODEL_PRINCIPAL_REQUIRED$/;
const opaque=()=>Object.freeze(Object.create(null));
const flush=()=>new Promise(r=>setImmediate(r));
const request='public fixture',command={protocol:'imortal-model-completion-command-v1',requestId:'11111111-1111-1111-1111-111111111111',requestDigest:createHash('sha256').update(request).digest('hex'),request};
const context={protocol:'imortal-model-channel-admission-v1',requestId:command.requestId,wireSha256:createHash('sha256').update(JSON.stringify(command)).digest('hex')};
const caller={accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'};
function fixture(t,composed=false){
 let wall=100000,tick=100,admissions=0,releases=0,credentials=0,egress=0;
 let onAdmit=()=>{},onAuth=()=>{},onVerify=()=>{};
 t.mock.method(performance,'now',()=>tick);
 const entries=new WeakMap(),leases=[];
 const ports={clock:()=>wall,
  admitNative:async c=>{admissions++;await onAdmit();const binding=opaque();entries.set(binding,{context:c,session:opaque()});return {binding,wireSha256:c.wireSha256,requestId:c.requestId,expiresAt:wall+10000};},
  checkNative:async b=>{const c=entries.get(b).context;return {accepted:true,wireSha256:c.wireSha256,requestId:c.requestId,expiresAt:wall+10000};},
  authenticateNative:async b=>({caller,session:entries.get(b).session}),releaseNative:async()=>{releases++;return true;}};
 const bridge=composed?createModelReceiverLeaseBridge(ports):{
  admitMessage:async c=>{admissions++;await onAdmit();const peer=opaque();entries.set(peer,{session:opaque()});return {peer,wireSha256:c.wireSha256,expiresAt:wall+10000,release(){releases++;}};},
  authenticatePeer:async peer=>{await onAuth();return {caller,session:entries.get(peer).session};},
  verifyCurrentChannel:async()=>{await onVerify();return true;},authorizeSession:async()=>true};
 const principal=createModelReceiverPrincipalBinding({bridge,clock:()=>wall,model:'public-fixture',privacy:'private',
  resolveCredential:async()=>{credentials++;throw Error('UNUSED');},fetchImpl:async()=>{egress++;throw Error('UNUSED');}});
 t.after(async()=>{for(const lease of leases)lease.release();await flush();assert.equal(credentials,0);assert.equal(egress,0);});
 return {principal,async admit(){const lease=await principal.admitMessage(context);leases.push(lease);return lease;},
  set tick(v){tick=v;},set wall(v){wall=v;},set onAdmit(v){onAdmit=v;},set onAuth(v){onAuth=v;},set onVerify(v){onVerify=v;},
  get admissions(){return admissions;},get releases(){return releases;}};
}
test('healthy wrapper preserves identity and exact command verification',async t=>{
 const f=fixture(t),lease=await f.admit(),auth=await f.principal.authenticatePeer(lease.peer);
 assert.equal(await f.principal.verifyCurrentChannel(lease.peer,auth.caller,command),true);
});
test('delayed admission cannot start a fresh elapsed budget with frozen wall clock',async t=>{
 const f=fixture(t);f.onAdmit=()=>{f.tick=10101;};await assert.rejects(f.admit(),denied);assert.equal(f.releases,1);
});
test('native identity returned after elapsed expiry is never published',async t=>{
 const f=fixture(t),lease=await f.admit();f.onAuth=()=>{f.tick=10101;};
 await assert.rejects(f.principal.authenticatePeer(lease.peer),denied);assert.equal(f.releases,1);
});
test('current-command result returned after elapsed expiry cannot bind the command',async t=>{
 const f=fixture(t),lease=await f.admit(),auth=await f.principal.authenticatePeer(lease.peer);
 f.onVerify=()=>{f.tick=10101;};await assert.rejects(f.principal.verifyCurrentChannel(lease.peer,auth.caller,command),denied);assert.equal(f.releases,1);
});
test('invalid initial elapsed readings cannot invoke underlying admission',async t=>{
 const f=fixture(t);for(const value of [NaN,Infinity,-1]){f.tick=value;await assert.rejects(f.admit(),denied);}
 assert.equal(f.admissions,0);assert.equal(f.releases,0);
});
test('elapsed rollback retires an admitted peer',async t=>{
 const f=fixture(t),lease=await f.admit();f.tick=99;
 await assert.rejects(f.principal.authenticatePeer(lease.peer),denied);assert.equal(f.releases,1);
});
test('wall-clock rollback remains denied alongside elapsed clock checks',async t=>{
 const f=fixture(t),lease=await f.admit();f.wall=99999;
 await assert.rejects(f.principal.authenticatePeer(lease.peer),denied);assert.equal(f.releases,1);
});
test('actual lease bridge plus principal wrapper preserves healthy verification and expiry fencing',async t=>{
 const f=fixture(t,true),lease=await f.admit(),auth=await f.principal.authenticatePeer(lease.peer);
 assert.equal(await f.principal.verifyCurrentChannel(lease.peer,auth.caller,command),true);
 f.tick=10101;await assert.rejects(f.principal.authenticatePeer(lease.peer),denied);await flush();assert.equal(f.releases,1);
});
test('large external timestamps do not erase fractional elapsed-time budget',async t=>{
 const f=fixture(t,true);f.wall=Number.MAX_SAFE_INTEGER-20000;f.tick=100.25;
 const lease=await f.admit();f.tick=10100.125;
 assert.equal((await f.principal.authenticatePeer(lease.peer)).caller.accountId,'account');
 f.tick=10100.25;await assert.rejects(f.principal.authenticatePeer(lease.peer),denied);
 await flush();assert.equal(f.releases,1);
});
