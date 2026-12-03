// I_Mortal public wire scope fixtures only; no controller/model or signing.
import test from 'node:test';import assert from 'node:assert/strict';
import {publicTradingReply} from '../src/public-native-reply.mjs';
import {createNativeTradingHandler} from '../src/native-bridge.mjs';
import {tradingResultConnectionScope} from '../../account-authentication-host/wwwroot/trading-result-policy.mjs';
const id='11111111-1111-4111-8111-111111111111',other='22222222-2222-4222-8222-222222222222';
const result=method=>method==='agent-stop'?{connectionId:id,authorizationRevoked:true,processStopped:false}:
 {connectionId:id,grantId:other,started:true,mode:'paper',exchangeId:'uniswap',expiresAt:1000};
for(const method of ['agent-start','agent-stop']){
 test(`${method} native handler binds the original connection scope`,async()=>{
  let substitute=true;
  const operation=method==='agent-start'?'startChatAgent':'stopChatAgent';
  const handler=createNativeTradingHandler({allowedOrigin:'https://wallet.example',
   nativeHost:{requestTradingAuthorization:async()=>{throw Error('Must not run');}},
   service:{[operation]:async()=>({...result(method),connectionId:substitute?other:id})}});
  const envelope={sourceOrigin:'https://wallet.example',session:'public-fixture-session',message:{channel:'imortal.trading.v1',id,method,payload:{connectionId:id}}};
  const rejected=await handler(envelope);assert.equal(rejected.ok,false);assert.equal(rejected.error,'NATIVE_PUBLIC_REPLY_REQUIRED');
  substitute=false;const accepted=await handler(envelope);assert.equal(accepted.ok,true);assert.equal(accepted.result.connectionId,id);
 });
 test(`${method} reply requires the actual requested connection`,()=>{
  const reply=value=>({channel:'imortal.trading.v1',id,ok:true,result:value});
  const accepted=publicTradingReply(reply(result(method)),'imortal.trading.v1',id,method,{connectionId:id});
  assert.equal(accepted.result.connectionId,id);
  for(const payload of [undefined,{}, {connectionId:other},{connectionId:'invalid'}])
   assert.throws(()=>publicTradingReply(reply(result(method)),'imortal.trading.v1',id,method,payload),/NATIVE_PUBLIC_REPLY_REQUIRED/);
 });
 test(`${method} scope rejects active input without reading it`,()=>{
  let calls=0;const payload={};Object.defineProperty(payload,'connectionId',{enumerable:true,get(){calls++;return id;}});
  assert.equal(tradingResultConnectionScope(method,payload),null);assert.equal(calls,0);
 });
}
test('agent start refuses extra fields and invalid acknowledgments',()=>{
 for(const value of [{...result('agent-start'),started:false},{...result('agent-start'),mode:'other'},
  {...result('agent-start'),expiresAt:'1000'},{...result('agent-start'),grantId:'invalid'},
  {...result('agent-start'),extra:'PUBLIC_EXTRA'}])
  assert.throws(()=>publicTradingReply({channel:'imortal.trading.v1',id,ok:true,result:value},'imortal.trading.v1',id,'agent-start',{connectionId:id}),/NATIVE_PUBLIC_REPLY_REQUIRED/);
});
test('browser correlates each control reply to its retained connection without retry',async()=>{
 const previous=globalThis.window;let listener,sends=0,substitute=true;
 globalThis.window={addEventListener(){},chrome:{webview:{addEventListener(_name,fn){listener=fn;},postMessage(message){
  sends++;queueMicrotask(()=>listener({data:{channel:message.channel,id:message.id,ok:true,
   result:{...result(message.method),connectionId:substitute?other:id}}}));
 }}}};
 try{
  const bridge=await import('../../account-authentication-host/wwwroot/native-trading-bridge.mjs?I_Mortal_control_scope');
  for(const method of ['agent-start','agent-stop'])await assert.rejects(bridge.nativeTradingRequest(method,{connectionId:id}),error=>error.code==='TEE_PROTECTED_EXECUTION_UNCERTAIN');
  assert.equal(sends,2);substitute=false;
  for(const method of ['agent-start','agent-stop'])assert.deepEqual(await bridge.nativeTradingRequest(method,{connectionId:id}),result(method));
  const before=sends;await assert.rejects(bridge.nativeTradingRequest('agent-start',{}));assert.equal(sends,before);
 }finally{if(previous===undefined)delete globalThis.window;else globalThis.window=previous;}
});
