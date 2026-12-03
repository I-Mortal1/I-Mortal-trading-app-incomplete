// I_Mortal composed software boundary only, not app/provider/native acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable,Writable} from 'node:stream';
import {createHash} from 'node:crypto';
import {createModelReceiverLeaseBridge} from '../src/model-receiver-lease-bridge.mjs';
import {createModelReceiverPrincipalBinding} from '../src/model-receiver-principal-binding.mjs';
import {serveModelReceiverChannel} from '../src/model-receiver-channel.mjs';
const denied=/^Error: PROTECTED_MODEL_CHANNEL_REQUIRED$/;
const opaque=()=>Object.freeze(Object.create(null));
const flush=()=>new Promise(r=>setImmediate(r));
function gate(t){let release;const promise=new Promise(r=>release=r);t.after(()=>release());return {promise,release};}
function fixture(t,{beforeAdmit=async()=>{},beforeAuth=async()=>{},beforeReply=async()=>{},retire=async()=>true}={}){
 const controller=new AbortController(),records=new WeakMap();
 let admissions=0,auths=0,releases=0,credentials=0,egress=0,writes='';
 const caller={accountId:'account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'};
 const ports={clock:()=>Date.now(),signal:controller.signal,
  admitNative:async context=>{admissions++;await beforeAdmit();const binding=opaque(),entry={context,session:opaque(),expiresAt:Date.now()+10000};records.set(binding,entry);return {binding,wireSha256:context.wireSha256,requestId:context.requestId,expiresAt:entry.expiresAt};},
  checkNative:async binding=>{const e=records.get(binding);return {accepted:true,wireSha256:e.context.wireSha256,requestId:e.context.requestId,expiresAt:e.expiresAt};},
  authenticateNative:async binding=>{auths++;const e=records.get(binding),replacement=await beforeAuth(auths);return {caller:replacement??caller,session:e.session};},
  releaseNative:async binding=>{assert.ok(records.has(binding));releases++;return retire();}};
 const bridge=createModelReceiverLeaseBridge(ports);
 const principal=createModelReceiverPrincipalBinding({bridge,clock:ports.clock,model:'public-fixture',privacy:'private',
  resolveCredential:async()=>{credentials++;throw Error('UNUSED_CREDENTIAL_PORT');},fetchImpl:async()=>{egress++;throw Error('UNUSED_PROVIDER_PORT');}});
 const request='public fixture',commands=[1,2].map(n=>({protocol:'imortal-model-completion-command-v1',requestId:n.toString(16).padStart(8,'0')+'-1111-1111-1111-111111111111',requestDigest:createHash('sha256').update(request).digest('hex'),request}));
 const input=Readable.from([Buffer.from(commands.map(c=>JSON.stringify(c)+'\n').join(''))]);
 const output=new Writable({write(bytes,_,done){writes+=bytes.toString();done();}});
 t.after(async()=>{controller.abort();await flush();assert.equal(credentials,0);assert.equal(egress,0);});
 return {controller,get admissions(){return admissions;},get releases(){return releases;},get writes(){return writes;},
  run:()=>serveModelReceiverChannel({input,output,signal:controller.signal,admitMessage:principal.admitMessage,receive:async(peer,wire)=>{
   const command=JSON.parse(wire),auth=await principal.authenticatePeer(peer);
   assert.equal(await principal.verifyCurrentChannel(peer,auth.caller,command),true);
   await beforeReply();
   return {protocol:'imortal-model-completion-result-v1',requestId:command.requestId,requestDigest:command.requestDigest,caller:auth.caller,data:{publicResult:true}};
  }})};
}
test('actual channel, principal and lease adapter preserve two valid sequential public frames',{timeout:2000},async t=>{
 const f=fixture(t);assert.equal((await f.run()).completed,2);await flush();
 assert.equal(f.admissions,2);assert.equal(f.releases,2);assert.equal(f.writes.trim().split('\n').length,2);
});
test('owner cancellation during acquisition returns before late binding and cleans it once',{timeout:2000},async t=>{
 const entered=gate(t),pending=gate(t),f=fixture(t,{beforeAdmit:async()=>{entered.release();await pending.promise;}});
 const operation=f.run();operation.catch(()=>{});await entered.promise;f.controller.abort();
 await assert.rejects(operation,denied);assert.equal(f.writes,'');assert.equal(f.releases,0);
 pending.release();await flush();assert.equal(f.releases,1);assert.equal(f.admissions,1);
});
test('owner cancellation during native authentication rejects before native identity returns',{timeout:2000},async t=>{
 const entered=gate(t),pending=gate(t),f=fixture(t,{beforeAuth:async()=>{entered.release();await pending.promise;}});
 const operation=f.run();operation.catch(()=>{});await entered.promise;f.controller.abort();await assert.rejects(operation,denied);
 pending.release();await flush();assert.equal(f.writes,'');assert.equal(f.releases,1);assert.equal(f.admissions,1);
});
test('owner cancellation after current verification suppresses late composed reply',{timeout:2000},async t=>{
 const entered=gate(t),pending=gate(t),f=fixture(t,{beforeReply:async()=>{entered.release();await pending.promise;}});
 const operation=f.run();operation.catch(()=>{});await entered.promise;f.controller.abort();await assert.rejects(operation,denied);
 pending.release();await flush();assert.equal(f.writes,'');assert.equal(f.releases,1);assert.equal(f.admissions,1);
});
test('failed native retirement acknowledgement prevents a second composed admission',{timeout:2000},async t=>{
 const f=fixture(t,{retire:async()=>false});await assert.rejects(f.run(),denied);await flush();
 assert.equal(f.admissions,1);assert.equal(f.releases,1);assert.equal(f.writes.trim().split('\n').length,1);
});
test('native account change cannot cross composed principal boundary or publish a result',{timeout:2000},async t=>{
 const f=fixture(t,{beforeAuth:async n=>n===2?{accountId:'other-account',agentId:'agent',ownerDeviceId:'device',sessionId:'session'}:undefined});
 await assert.rejects(f.run(),denied);await flush();assert.equal(f.writes,'');assert.equal(f.admissions,1);assert.equal(f.releases,1);
});
