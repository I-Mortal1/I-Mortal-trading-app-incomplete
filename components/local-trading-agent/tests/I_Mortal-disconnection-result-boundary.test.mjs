// I_Mortal public reply fixtures only; no provider/account/signing calls.
import test from 'node:test';
import assert from 'node:assert/strict';
import {publicTradingReply} from '../src/public-native-reply.mjs';
import {allowsTradingResult} from '../../account-authentication-host/wwwroot/trading-result-policy.mjs';
import {createNativeTradingHandler} from '../src/native-bridge.mjs';
const id='11111111-1111-4111-8111-111111111111';
for(const method of ['disconnect','revoke']){
 test(`${method} permits only the actual disconnected result`,()=>{
  for(const result of [{connectionId:id,connected:false},Object.assign(Object.create(null),{connectionId:id,connected:false})])
   assert.equal(allowsTradingResult(method,result,id),true);
  for(const result of [null,undefined,true,[],{},{connected:false},{connectionId:'22222222-2222-4222-8222-222222222222',connected:false}, {connected:true},{connected:0},{connected:'false'},
    {connectionId:id,connected:false,diagnostic:'PUBLIC_UNEXPECTED_FIELD'},{connected:false,optional:undefined}])
   assert.equal(allowsTradingResult(method,result,id),false);
 });
 test(`${method} refuses active properties without invoking them`,()=>{
  let calls=0;const result={};Object.defineProperty(result,'connected',{enumerable:true,get(){calls++;return false;}});
  assert.equal(allowsTradingResult(method,result,id),false);assert.equal(calls,0);
 });
 test(`${method} native handler withholds unexpected result fields`,async()=>{
  let effects=0;
  const handle=createNativeTradingHandler({allowedOrigin:'https://wallet.example',
   nativeHost:{requestTradingAuthorization:async()=>{throw Error('Unexpected approval');}},
   service:{[method]:async()=>{effects++;return {connectionId:id,connected:false,diagnostic:'PUBLIC_UNEXPECTED_FIELD'};}}});
  const reply=await handle({sourceOrigin:'https://wallet.example',session:'public-fixture-session',
   message:{channel:'imortal.trading.v1',id,method,payload:{connectionId:id}}});
  assert.equal(effects,1);assert.equal(reply.ok,false);assert.equal(reply.error,'NATIVE_PUBLIC_REPLY_REQUIRED');
  assert.equal(JSON.stringify(reply).includes('PUBLIC_UNEXPECTED_FIELD'),false);
 });
 test(`${method} rejects malformed scope before calling the service`,async()=>{
  const effects=[];
  const handle=createNativeTradingHandler({allowedOrigin:'https://wallet.example',
   nativeHost:{requestTradingAuthorization:async()=>{throw Error('Unexpected approval');}},
   service:{[method]:async(session,connectionId)=>{effects.push([session,connectionId]);return {connectionId:id,connected:false};}}});
  const call=payload=>handle({sourceOrigin:'https://wallet.example',session:'public-fixture-session',
   message:{channel:'imortal.trading.v1',id,method,payload}});
  for(const payload of [{},{connectionId:'invalid'},{connectionId:[id]},{connectionId:id,unexpected:true}]){
   assert.equal((await call(payload)).ok,false);
  }
  assert.equal(effects.length,0);
  assert.equal((await call({connectionId:id})).ok,true);
  assert.deepEqual(effects,[['public-fixture-session',id]]);
 });
 test(`${method} public reply keeps normal disconnected data`,()=>{
  const reply=publicTradingReply({channel:'imortal.trading.v1',id,ok:true,result:{connectionId:id,connected:false}},'imortal.trading.v1',id,method,{connectionId:id});
  assert.deepEqual(JSON.parse(JSON.stringify(reply.result)),{connectionId:id,connected:false});
 });
}
test('browser refuses invalid disconnection results without retry and accepts valid ones',async()=>{
 const previous=globalThis.window;let listener,sends=0,invalid=true;
 globalThis.window={addEventListener(){},chrome:{webview:{addEventListener(_name,fn){listener=fn;},postMessage(message){
  sends++;queueMicrotask(()=>listener({data:{channel:message.channel,id:message.id,ok:true,
   result:invalid?{connectionId:'22222222-2222-4222-8222-222222222222',connected:false}:{connectionId:id,connected:false}}}));
 }}}};
 try{
  const bridge=await import('../../account-authentication-host/wwwroot/native-trading-bridge.mjs?I_Mortal_disconnect_schema');
  for(const method of ['disconnect','revoke'])await assert.rejects(bridge.nativeTradingRequest(method,{connectionId:id}),error=>error.code==='TEE_PROTECTED_EXECUTION_UNCERTAIN');
  assert.equal(sends,2);invalid=false;
  for(const method of ['disconnect','revoke'])assert.deepEqual(await bridge.nativeTradingRequest(method,{connectionId:id}),{connectionId:id,connected:false});
  assert.equal(sends,4);
 }finally{if(previous===undefined)delete globalThis.window;else globalThis.window=previous;}
});
