import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable,Writable} from 'node:stream';
import {createWorkerDispatcher,serveNativeWorker,loadNativeRuntime} from '../src/native-worker.mjs';
import {runtimeReleaseFixture} from './runtime-release-fixture.mjs';
const id='a1234567-1234-1234-1234-123456789abc';
function fixture(){let account='native-session',calls=[];const dispatch=createWorkerDispatcher({allowedOrigin:'https://wallet.example',verifyReleaseCurrent:async()=>true,nativeHost:{requestTradingAuthorization:async()=>{throw Error();}},getSession:async()=>account,service:{enroll:async session=>{calls.push(session);return {ownerDeviceId:'fixture-device',deviceAuthenticated:true,paperReady:true,liveEnrollmentReady:false,liveAuthorized:false,expiresAt:2000000000};}}});return {dispatch,calls,setSession:value=>account=value};}
const request=(extra={})=>({sourceOrigin:'https://wallet.example',message:{channel:'imortal.trading.v1',id,method:'enroll',payload:{accountId:'browser-imposter'},...extra}});
test('uses native session rather than browser identity, checks it every request',async()=>{const f=fixture();assert.equal((await f.dispatch(request())).ok,true);f.setSession(null);assert.equal((await f.dispatch(request())).error,'AUTHENTICATED_NATIVE_SESSION_REQUIRED');assert.deepEqual(f.calls,['native-session']);});
test('session loss or replacement during service work withholds private replies',async()=>{
 for(const replacement of [null,'replacement-session']){
  let session='original-session';
  const dispatch=createWorkerDispatcher({allowedOrigin:'https://wallet.example',verifyReleaseCurrent:async()=>true,
   getSession:async()=>session,nativeHost:{requestTradingAuthorization:async()=>{}},
   service:{enroll:async()=>{session=replacement;return{private:'never release this response'};}}});
  const result=await dispatch(request());assert.equal(result.ok,false);assert.equal(result.error,'AUTHENTICATED_NATIVE_SESSION_REQUIRED');assert.ok(!JSON.stringify(result).includes('never release'));
 }
});
test('release change during final session validation withholds the reply',async()=>{
 let checks=0,allowed=true;
 const dispatch=createWorkerDispatcher({allowedOrigin:'https://wallet.example',verifyReleaseCurrent:async()=>allowed,
  getSession:async()=>{if(++checks===2)allowed=false;return 'same-session';},
  nativeHost:{requestTradingAuthorization:async()=>{}},service:{enroll:async()=>({private:'never release'})}});
 const result=await dispatch(request());assert.equal(result.ok,false);assert.equal(result.error,'SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');assert.ok(!JSON.stringify(result).includes('never release'));
});
test('rejects origin, arbitrary commands and identity-bearing envelopes',async()=>{const f=fixture();assert.equal(await f.dispatch({...request(),sourceOrigin:'https://evil.example'}),null);assert.equal(await f.dispatch({...request(),session:'forged'}),null);assert.equal((await f.dispatch(request({method:'exec'}))).ok,false);assert.deepEqual(f.calls,[]);});
test('bounded framing supports split packets without executing twice',async()=>{const f=fixture(),wire=JSON.stringify(request())+'\n';let output='';await serveNativeWorker({input:Readable.from([wire.slice(0,10),wire.slice(10)]),output:new Writable({write(chunk,_,done){output+=chunk;done();}}),dispatch:f.dispatch});assert.equal(JSON.parse(output).id,id);assert.equal(f.calls.length,1);});
test('oversized or partial input stops the worker without a service call',async()=>{for(const wire of ['x'.repeat(32769),JSON.stringify(request())]){const f=fixture();await assert.rejects(serveNativeWorker({input:Readable.from([wire]),output:new Writable({write(_,__,done){done();}}),dispatch:f.dispatch}));assert.equal(f.calls.length,0);}});
test('runtime loader requires an absolute pinned deployment module',async()=>{await assert.rejects(loadNativeRuntime({runtimeModule:'./browser-choice.mjs',runtimeSha256:'a'.repeat(64)}),/INVALID_NATIVE_WORKER_CONFIGURATION/);});

test('trusted runtime proof binding and development adapters are checked independently',async()=>{
 for(const mode of ['valid','proof','local','inference']){
  const root=await mkdtemp(join(tmpdir(),'imortal-proof-runtime-'));
  try{
   const runtimeModule=join(root,'runtime.mjs');
   const source=`export function createNativeTradingRuntime(config,caps){return {service:{usesDevelopmentLocalExecution:${mode==='local'},usesDevelopmentInferenceAdapters:${mode==='inference'}},nativeHost:{proveTradingDevicePossession:${mode==='proof'?'async()=>null':'caps.proveTradingDevicePossession'}}};}`;
   await writeFile(runtimeModule,source);
   const f=await runtimeReleaseFixture(root,{runtimeModule,runtimeSha256:createHash('sha256').update(source).digest('hex')});
   const proof=async()=>{throw Error('fixture only');};
   // Fresh module instance gives this test its own release-lifetime state.
   const {loadNativeRuntime:load}=await import('../src/native-worker.mjs?proof-fixture='+mode);
   const task=load(f.config,{...f.capabilities,proveTradingDevicePossession:proof});
   if(mode==='valid')assert.equal((await task).nativeHost.proveTradingDevicePossession,proof);
   else await assert.rejects(task,new RegExp(mode==='proof'?'NATIVE_DEVICE_PROOF_PROVIDER_REQUIRED':mode==='local'?'TEE_PROTECTED_EXECUTION_REQUIRED':'TEE_PROTECTED_INFERENCE_REQUIRED'));
  }finally{await rm(root,{recursive:true,force:true});}
 }
});

test('live and external LLM flags cannot import runtime code before production TEE authorization',async()=>{
 const root=await mkdtemp(join(tmpdir(),'imortal-no-ungated-import-'));
 try{
  const runtimeModule=join(root,'runtime.mjs'),marker='__imortal_unattested_import_fixture';
  const source=`globalThis.${marker}=true;export async function createNativeTradingRuntime(){return {nativeHost:{}};}`;
  await writeFile(runtimeModule,source);const config={runtimeModule,runtimeSha256:createHash('sha256').update(source).digest('hex')};
  delete globalThis[marker];
  await assert.rejects(loadNativeRuntime({...config,execution:{enabled:true,ownerKeyPolicy:'isolated'}}),/TEE_PRODUCTION_ACTIVATION_REQUIRED/);
  await assert.rejects(loadNativeRuntime({...config,bankr:{enabled:true}}),/TEE_EXTERNAL_SERVICE_ACTIVATION_REQUIRED/);
  assert.equal(globalThis[marker],undefined);
 }finally{await rm(root,{recursive:true,force:true});}
});
test('non-boolean execution flags are rejected instead of reaching runtime initialization',async()=>{
 for(const enabled of ['true','false',1,{}]){await assert.rejects(loadNativeRuntime({execution:{enabled}}),/INVALID_NATIVE_WORKER_CONFIGURATION/);await assert.rejects(loadNativeRuntime({bankr:{enabled}}),/INVALID_NATIVE_WORKER_CONFIGURATION/);}
});
test('an entry hash and a config approval flag cannot import an unsigned release',async()=>{
 const root=await mkdtemp(join(tmpdir(),'imortal-unsigned-runtime-'));
 try{
  const runtimeModule=join(root,'runtime.mjs'),source='globalThis.__imortalUnsignedFixture=true;export function createNativeTradingRuntime(){return {nativeHost:{}};}';
  await writeFile(runtimeModule,source);delete globalThis.__imortalUnsignedFixture;
  const config={runtimeModule,runtimeSha256:createHash('sha256').update(source).digest('hex'),runtimeReleaseApproved:true};
  await assert.rejects(loadNativeRuntime(config),/INVALID_NATIVE_WORKER_CONFIGURATION/);
  const {runtimeReleaseApproved,...allowed}=config;
  await assert.rejects(loadNativeRuntime(allowed),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
  await assert.rejects(loadNativeRuntime(allowed,{runtimeReleaseVerifier:{verify:async()=>true}}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
  assert.equal(globalThis.__imortalUnsignedFixture,undefined);
 }finally{await rm(root,{recursive:true,force:true});}
});
test('release revocation before service use or during a response never releases private results',async()=>{
 for(const phase of ['before','session','service']){
  let allowed=phase!=='before',calls=0;
  const dispatch=createWorkerDispatcher({allowedOrigin:'https://wallet.example',verifyReleaseCurrent:async()=>allowed,
   getSession:async()=>{if(phase==='session')allowed=false;return 'session';},
   nativeHost:{requestTradingAuthorization:async()=>{}},service:{enroll:async()=>{calls++;allowed=false;return {private:'never expose'};}}});
  const reply=await dispatch(request());assert.equal(reply.ok,false);assert.equal(reply.error,'SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');
  assert.equal(JSON.stringify(reply).includes('never expose'),false);assert.equal(calls,phase==='service'?1:0);
 }
});
test('changing a verified release in the same process requires a fresh native worker',async()=>{
 const root=await mkdtemp(join(tmpdir(),'imortal-release-restart-'));
 const {loadNativeRuntime:load}=await import('../src/native-worker.mjs?restart-fixture');
 try{
  const runtimeModule=join(root,'runtime.mjs'),source='globalThis.__imortalHotSwitchFixture=true;export function createNativeTradingRuntime(){return {nativeHost:{}};}';
  await writeFile(runtimeModule,source);delete globalThis.__imortalHotSwitchFixture;
  const first=join(root,'first.mjs'),initial='export function createNativeTradingRuntime(){return {nativeHost:{}};}';
  await writeFile(first,initial);const prior=await runtimeReleaseFixture(root,{runtimeModule:first,runtimeSha256:createHash('sha256').update(initial).digest('hex')});
  await load(prior.config,prior.capabilities);
  const f=await runtimeReleaseFixture(root,{runtimeModule,runtimeSha256:createHash('sha256').update(source).digest('hex')});
  await assert.rejects(load(f.config,f.capabilities),/NATIVE_RUNTIME_RESTART_REQUIRED/);
  assert.equal(globalThis.__imortalHotSwitchFixture,undefined);
 }finally{await rm(root,{recursive:true,force:true});}
});
