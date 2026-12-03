import test from 'node:test';
import assert from 'node:assert/strict';
import {snapshotNativeEnvelope} from '../src/native-request-snapshot.mjs';
import {createWorkerDispatcher} from '../src/native-worker.mjs';
import {createNativeTradingHandler} from '../src/native-bridge.mjs';
const origin='https://wallet.example',id='11111111-1111-4111-8111-111111111111';
const envelope=()=>({sourceOrigin:origin,message:{channel:'imortal.trading.v1',id,method:'transaction-history',payload:{page:1}}});
const host={requestTradingAuthorization:async()=>{throw Error('no approval');}};
test('worker pins the complete request before awaiting release authority',async()=>{
 const input=envelope();let page,checks=0;
 const dispatch=createWorkerDispatcher({allowedOrigin:origin,nativeHost:host,getSession:async()=>'native',verifyReleaseCurrent:async()=>{
  if(++checks===1){input.sourceOrigin='https://other.invalid';input.message.method='shell';input.message.id='changed';input.message.payload.page=999;input.message.payload.path='.env';}
  return true;
 },service:{transactionHistory:async(_,payload)=>{page=payload.page;assert.deepEqual(payload,{page:1});return {page};}}});
 const reply=await dispatch(input);assert.equal(reply.ok,true);assert.equal(page,1);assert.equal(reply.id,id);
});
test('worker pins request before awaiting native session authority',async()=>{
 const input=envelope();let calls=0;
 const dispatch=createWorkerDispatcher({allowedOrigin:origin,nativeHost:host,verifyReleaseCurrent:async()=>true,getSession:async()=>{input.message.payload.page=999;return 'native';},service:{transactionHistory:async(_,payload)=>{calls++;assert.equal(payload.page,1);return {};}}});
 assert.equal((await dispatch(input)).ok,true);assert.equal(calls,1);
});
test('direct bridge detaches and freezes payload while preserving opaque native identity',async()=>{
 const input={...envelope(),session:Object.freeze({native:true})},original=input.session;
 const handle=createNativeTradingHandler({allowedOrigin:origin,nativeHost:host,service:{transactionHistory:async(session,payload)=>{
  input.message.payload.page=99;assert.equal(session,original);assert.equal(payload.page,1);assert(Object.isFrozen(payload));assert.throws(()=>{payload.page=2;},TypeError);return {};
 }}});
 assert.equal((await handle(input)).ok,true);
});
test('accessors and proxies cannot run in either bridge entry point',async()=>{
 let invoked=0,authority=0;
 const dispatch=createWorkerDispatcher({allowedOrigin:origin,nativeHost:host,getSession:async()=>{authority++;return 'native';},verifyReleaseCurrent:async()=>{authority++;return true;},service:{}});
 const direct=createNativeTradingHandler({allowedOrigin:origin,nativeHost:host,service:{}});
 for(const part of ['sourceOrigin','message','payload']){
  const input=envelope(),object=part==='payload'?input.message:input;
  Object.defineProperty(object,part,{enumerable:true,get(){invoked++;throw Error('getter');}});
  assert.equal(await dispatch(input),null);assert.equal(await direct(input),null);
 }
 const traps={get(){invoked++;throw Error('proxy');},getPrototypeOf(){invoked++;throw Error('proxy');},ownKeys(){invoked++;throw Error('proxy');}};
 for(const input of [new Proxy(envelope(),traps),{...envelope(),message:new Proxy(envelope().message,traps)}]){
  assert.equal(await dispatch(input),null);assert.equal(await direct(input),null);
 }
 assert.equal(invoked,0);assert.equal(authority,0);
});
test('cycles native objects sparse arrays active serializers and ambiguous properties are denied',()=>{
 const circular={};circular.self=circular;
 for(const payload of [circular,new Date(),Buffer.from('public'),{toJSON(){throw Error('serializer');}},Object.assign([], {extra:1}),new Array(1),JSON.parse('{"__proto__":{}}'),{value:Infinity},{value:1n}])assert.throws(()=>snapshotNativeEnvelope({...envelope(),message:{...envelope().message,payload}}),/INVALID_NATIVE_REQUEST/);
});
test('wire bounds include JSON escape expansion and depth',()=>{
 for(const value of ['x'.repeat(32769),'\u0001'.repeat(6000)])assert.throws(()=>snapshotNativeEnvelope({...envelope(),message:{...envelope().message,payload:{value}}}),/INVALID_NATIVE_REQUEST/);
 let deep={};for(let i=0;i<26;i++)deep={nested:deep};assert.throws(()=>snapshotNativeEnvelope({...envelope(),message:{...envelope().message,payload:deep}}),/INVALID_NATIVE_REQUEST/);
});
test('session is never copied or inspected and cannot enter a worker envelope',()=>{
 let invoked=0;const session=new Proxy({}, {get(){invoked++;throw Error('private');},ownKeys(){invoked++;throw Error('private');},getPrototypeOf(){invoked++;throw Error('private');}}),input={...envelope(),session};
 assert.throws(()=>snapshotNativeEnvelope(input),/INVALID_NATIVE_REQUEST/);const copy=snapshotNativeEnvelope(input,{allowSession:true});assert.equal(copy.session,session);assert.equal(invoked,0);
});
test('ordinary serialized requests and optional fields retain their wire values',()=>{
 const input=envelope();input.message.payload.items=['ETH',null,1,true];input.message.payload.optional=undefined;
 const copy=snapshotNativeEnvelope(input);assert.deepEqual(JSON.parse(JSON.stringify(copy)),JSON.parse(JSON.stringify(input)));assert(Object.isFrozen(copy.message.payload.items));input.message.payload.items[0]='changed';assert.equal(copy.message.payload.items[0],'ETH');
});
