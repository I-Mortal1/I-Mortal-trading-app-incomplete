import test from 'node:test';
import assert from 'node:assert/strict';
import {tradingReplyEnvelope} from '../../account-authentication-host/wwwroot/trading-reply-envelope.mjs';
import {publicTradingReply} from '../src/public-native-reply.mjs';
const id='11111111-1111-4111-8111-111111111111';
const success=()=>({channel:'imortal.trading.v1',id,ok:true,result:{state:'public'}});
test('closed success and failure envelopes preserve optional results',()=>{
 for(const value of [success(),{channel:'imortal.trading.v1',id,ok:true},{channel:'imortal.trading.v1',id,ok:false,error:'NATIVE_HOST_INTEGRATION_REQUIRED'}]){
  assert(tradingReplyEnvelope(value,'imortal.trading.v1',id));
  assert.deepEqual(JSON.parse(JSON.stringify(publicTradingReply(value,'imortal.trading.v1',id))),value);
 }
});
for(const [name,mutate] of Object.entries({
 mixed:value=>({...value,error:'FAILED'}),extra:value=>({...value,confirmed:true}),boolean:value=>({...value,ok:1}),
 missing:value=>{delete value.ok;return value;},failureResult:value=>({...value,ok:false,error:'FAILED'}),
 errorText:value=>({channel:value.channel,id,ok:false,error:'provider diagnostic'}),
 wrongId:value=>({...value,id:'other'}),wrongChannel:value=>({...value,channel:'other'}),
}))test('reply envelope rejects '+name,()=>{
 const value=mutate(success());assert.equal(tradingReplyEnvelope(value,'imortal.trading.v1',id),null);
 assert.throws(()=>publicTradingReply(value,'imortal.trading.v1',id),/NATIVE_PUBLIC_REPLY_REQUIRED/);
});
test('root and nested accessors cannot execute in the shared public reply guard',()=>{
 let calls=0;const value=success();Object.defineProperty(value,'ok',{enumerable:true,get(){calls++;return true;}});
 assert.equal(tradingReplyEnvelope(value),null);assert.throws(()=>publicTradingReply(value));
 const nested=success();Object.defineProperty(nested.result,'note',{enumerable:true,get(){calls++;return 'private';}});
 assert.throws(()=>publicTradingReply(nested));assert.equal(calls,0);
});
test('shared reply snapshot detaches service-owned nested results',()=>{
 const value=success(),copy=publicTradingReply(value,'imortal.trading.v1',id);value.result.state='changed';
 assert.equal(copy.result.state,'public');assert(Object.isFrozen(copy));
});
test('browser consumer rejects malformed correlated reply as uncertain without retry',async()=>{
 const previous=globalThis.window;let listener,sends=0;
 globalThis.window={addEventListener(){},chrome:{webview:{addEventListener(_name,fn){listener=fn;},postMessage(message){sends++;queueMicrotask(()=>listener({data:{channel:message.channel,id:message.id,ok:true,error:'FAILED',result:{confirmed:true}}}));}}}};
 try{
  const bridge=await import('../../account-authentication-host/wwwroot/native-trading-bridge.mjs?I_Mortal_reply_test');
  await assert.rejects(bridge.nativeTradingRequest('status',{}),error=>error.code==='TEE_PROTECTED_EXECUTION_UNCERTAIN');
  assert.equal(sends,1);
 }finally{if(previous===undefined)delete globalThis.window;else globalThis.window=previous;}
});
