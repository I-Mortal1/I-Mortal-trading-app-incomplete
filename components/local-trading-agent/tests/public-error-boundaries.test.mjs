import test from 'node:test';
import assert from 'node:assert/strict';
const root=process.env.IMORTAL_AGENT_SOURCE??new URL('../src/',import.meta.url).href;
const {createWorkerDispatcher}=await import(new URL('native-worker.mjs',root));
const {TeeInferenceAccounts}=await import(new URL('tee-inference-accounts.mjs',root));
const allowedOrigin='https://wallet.example',caller={accountId:'a',agentId:'b',ownerDeviceId:'c',sessionId:'d'};
const request={sourceOrigin:allowedOrigin,message:{channel:'imortal.trading.v1',id:'a1234567-1234-1234-1234-123456789abc',method:'enroll',payload:{}}};
for(const boundary of ['release','session','account','reference'])for(const kind of ['data','unknown','getter','changing','inherited','proxy','string','null'])test(`${boundary} error projection: ${kind}`,async()=>{
 let reads=0;const code=boundary==='release'||boundary==='session'?'SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED':'INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED';
 const sentinel='SYNTHETIC_SECRET_DIAGNOSTIC';
 const values={data:Object.assign(Error(code),{private_payload:sentinel}),unknown:Error(sentinel),getter:Object.defineProperty({},'message',{get(){reads++;throw Error(sentinel);}}),changing:Object.defineProperty({},'message',{get(){return ++reads===1?code:sentinel;}}),inherited:Object.create({message:code}),proxy:new Proxy({},{getOwnPropertyDescriptor(){throw Error(sentinel);}}),string:sentinel,null:null};
 const original=values[kind];let observed;
 if(boundary==='release'||boundary==='session'){
  const fail=async()=>{throw original;};
  const dispatch=createWorkerDispatcher({allowedOrigin,service:{},nativeHost:{requestTradingAuthorization:async()=>{throw Error('Must not authorize');}},getSession:boundary==='session'?fail:async()=> 'native',verifyReleaseCurrent:boundary==='release'?fail:async()=>true});
  observed=await dispatch(request);assert.equal(observed.ok,false);assert.equal(observed.error,kind==='data'?code:'AUTHENTICATED_NATIVE_SESSION_REQUIRED');
 }else{
  const gateway={verifyCurrentChannel:async()=>true,executeAccountOperation:async()=>{throw original;},executeCollectionOperation:async()=>{throw original;}};
  const c=new TeeInferenceAccounts({authenticate:async()=>caller,gateway});
  await assert.rejects(boundary==='account'?c.status('session',{providerId:'surplus'}):c.collect('session','holding-ref'),e=>{assert.notEqual(e,original);assert.equal(e.message,kind==='data'?code:'TEE_PROTECTED_INFERENCE_REQUIRED');observed={message:e.message};assert.equal(Object.hasOwn(e,'private_payload'),false);return true;});
 }
 assert(!JSON.stringify(observed).includes(sentinel));assert.equal(reads,0);
});
