// I_Mortal public control reply fixtures; no model, process controller or provider.
import test from 'node:test';
import assert from 'node:assert/strict';
import {allowsTradingResult} from '../../account-authentication-host/wwwroot/trading-result-policy.mjs';
import {createNativeTradingHandler} from '../src/native-bridge.mjs';
import {publicReply} from '../src/public-native-reply.mjs';
const id='11111111-1111-4111-8111-111111111111';
const stopped=()=>({authorizationRevoked:true,processStopped:false,connectionId:id});
test('explicit owner-key export denial remains public; export authority and material do not',()=>{
 assert.equal(publicReply({ownerPrivateKeyExportAllowed:false}).ownerPrivateKeyExportAllowed,false);
 for(const value of [true,0,'false',null,{},'PUBLIC_NOT_KEY_MATERIAL'])
  assert.throws(()=>publicReply({ownerPrivateKeyExportAllowed:value}),/NATIVE_PUBLIC_REPLY_REQUIRED/);
 for(const name of ['ownerPrivateKeyExport','ownerEncryptedKey','ownerPrivateKeyExportPayload'])
  assert.throws(()=>publicReply({[name]:false}),/NATIVE_PUBLIC_REPLY_REQUIRED/);
});
test('chat clear permits only the exact cleared result',()=>{
 assert.equal(allowsTradingResult('bankr-chat-clear',{cleared:true}),true);
 for(const value of [null,[],{}, {cleared:false},{cleared:1},{cleared:'true'},{cleared:true,diagnostic:'PUBLIC_EXTRA'}])
  assert.equal(allowsTradingResult('bankr-chat-clear',value),false);
});
test('agent stop distinguishes revocation from confirmed process shutdown',()=>{
 for(const processStopped of [true,false])assert.equal(allowsTradingResult('agent-stop',{...stopped(),processStopped}),true);
 for(const value of [null,[],{}, {...stopped(),authorizationRevoked:false},{...stopped(),authorizationRevoked:1},
  {...stopped(),processStopped:'false'},{...stopped(),connectionId:'invalid'}, {...stopped(),diagnostic:'PUBLIC_EXTRA'}])
  assert.equal(allowsTradingResult('agent-stop',value),false);
});
for(const [method,field] of [['bankr-chat-clear','cleared'],['agent-stop','processStopped']]){
 test(`${method} rejects accessors without invoking them`,()=>{
  let calls=0;const result=method==='agent-stop'?stopped():{};
  Object.defineProperty(result,field,{enumerable:true,get(){calls++;return true;}});
  assert.equal(allowsTradingResult(method,result),false);assert.equal(calls,0);
 });
 test(`${method} handler withholds extra data and preserves normal operation`,async()=>{
  let extra=true,calls=0;
  const result=()=>method==='agent-stop'?stopped():{cleared:true};
  const operation=method==='agent-stop'?'stopChatAgent':'clearBankrChat';
  const handler=createNativeTradingHandler({allowedOrigin:'https://wallet.example',
   nativeHost:{requestTradingAuthorization:async()=>{throw Error('Unexpected approval');}},
   service:{[operation]:async()=>{calls++;return extra?{...result(),diagnostic:'PUBLIC_EXTRA'}:result();}}});
  const envelope={sourceOrigin:'https://wallet.example',session:'public-fixture-session',message:{channel:'imortal.trading.v1',id,method,payload:method==='agent-stop'?{connectionId:id}:{}}};
  const rejected=await handler(envelope);
  assert.equal(rejected.ok,false);assert.equal(rejected.error,'NATIVE_PUBLIC_REPLY_REQUIRED');
  assert.equal(JSON.stringify(rejected).includes('PUBLIC_EXTRA'),false);
  extra=false;const accepted=await handler(envelope);
  assert.equal(accepted.ok,true);assert.deepEqual(JSON.parse(JSON.stringify(accepted.result)),result());assert.equal(calls,2);
 });
}
test('browser preserves valid control outcomes and rejects extras without retry',async()=>{
 const previous=globalThis.window;let listener,sends=0,invalid=true;
 globalThis.window={addEventListener(){},chrome:{webview:{addEventListener(_name,fn){listener=fn;},postMessage(message){
  sends++;const result=message.method==='agent-stop'?stopped():{cleared:true};
  queueMicrotask(()=>listener({data:{channel:message.channel,id:message.id,ok:true,result:invalid?{...result,diagnostic:'PUBLIC_EXTRA'}:result}}));
 }}}};
 try{
  const bridge=await import('../../account-authentication-host/wwwroot/native-trading-bridge.mjs?I_Mortal_control_results');
  const payload=method=>method==='agent-stop'?{connectionId:id}:{};
  for(const method of ['bankr-chat-clear','agent-stop'])await assert.rejects(bridge.nativeTradingRequest(method,payload(method)),error=>error.code==='TEE_PROTECTED_EXECUTION_UNCERTAIN');
  assert.equal(sends,2);invalid=false;
  for(const method of ['bankr-chat-clear','agent-stop'])assert.deepEqual(await bridge.nativeTradingRequest(method,payload(method)),method==='agent-stop'?stopped():{cleared:true});
  assert.equal(sends,4);
 }finally{if(previous===undefined)delete globalThis.window;else globalThis.window=previous;}
});
