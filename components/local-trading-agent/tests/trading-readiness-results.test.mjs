import test from 'node:test';
import assert from 'node:assert/strict';
import {publicTradingReply} from '../src/public-native-reply.mjs';
import {allowsTradingResult} from '../../account-authentication-host/wwwroot/trading-result-policy.mjs';
import {createNativeTradingHandler} from '../src/native-bridge.mjs';
const id='11111111-1111-4111-8111-111111111111';
const enrollment=()=>({ownerDeviceId:'device',deviceAuthenticated:true,paperReady:true,liveEnrollmentReady:true,liveAuthorized:false,expiresAt:1000});
const row=()=>({connectionId:id,exchangeId:'uniswap',network:'Ethereum',market:'ETH/USDC',tradeExpiry:'1h',mode:'paper',expiresAt:1000,connected:false});
const reply=result=>({channel:'imortal.trading.v1',id,ok:true,result});
for(const [name,method,result] of [
 ['enrollment-extra','enroll',{...enrollment(),diagnostic:'SYNTHETIC_PUBLIC_DIAGNOSTIC'}],
 ['enrollment-live-authority','enroll',{...enrollment(),liveAuthorized:true}],
 ['enrollment-time-string','enroll',{...enrollment(),expiresAt:'1000'}],
 ['enrollment-numeric-boolean','enroll',{...enrollment(),deviceAuthenticated:1}],
 ['status-extra','status',[{...row(),debug:'SYNTHETIC_PUBLIC_DIAGNOSTIC'}]],
 ['paper-connected','status',[{...row(),connected:true}]],
 ['status-not-array','status',{}],
 ['agent-login-authority','status',[{connectionId:id,exchangeId:'uniswap',mode:'live',expiresAt:1000,connected:true,tradingAuthorized:true,appLoginAllowed:true}]],
])test('readiness result rejects '+name,()=>{
 assert.throws(()=>publicTradingReply(reply(result),'imortal.trading.v1',id,method),/NATIVE_PUBLIC_REPLY_REQUIRED/);
});
test('actual enrollment and both current status shapes remain valid public data',()=>{
 for(const [method,result] of [['enroll',enrollment()],['status',[]],['status',[row()]],['status',[{connectionId:id,exchangeId:'uniswap',mode:'live',expiresAt:1000,connected:true,tradingAuthorized:true,appLoginAllowed:false}]]])
  assert.deepEqual(JSON.parse(JSON.stringify(publicTradingReply(reply(result),'imortal.trading.v1',id,method).result)),result);
});
test('status bounds rows, density and active properties without invoking accessors',()=>{
 assert(allowsTradingResult('status',Array.from({length:100},row)));
 assert.equal(allowsTradingResult('status',Array.from({length:101},row)),false);
 assert.equal(allowsTradingResult('status',new Array(1)),false);
 let calls=0;const value=enrollment();Object.defineProperty(value,'expiresAt',{enumerable:true,get(){calls++;return 1000;}});
 assert.equal(allowsTradingResult('enroll',value),false);assert.equal(calls,0);
});
test('readiness timestamps reject booleans, fractions and unsafe integers',()=>{
 for(const expiresAt of [true,0,-1,1.5,9007199254740992,Infinity])assert.equal(allowsTradingResult('enroll',{...enrollment(),expiresAt}),false);
});
test('native handler does not release extra enrollment result data',async()=>{
 const handle=createNativeTradingHandler({allowedOrigin:'https://wallet.example',nativeHost:{requestTradingAuthorization:async()=>null},service:{enroll:async()=>({...enrollment(),diagnostic:'SYNTHETIC_PUBLIC_DIAGNOSTIC'})}});
 const value=await handle({sourceOrigin:'https://wallet.example',session:'native',message:{channel:'imortal.trading.v1',id,method:'enroll',payload:{}}});
 assert.equal(value.ok,false);assert.equal(value.error,'NATIVE_PUBLIC_REPLY_REQUIRED');assert(!JSON.stringify(value).includes('SYNTHETIC_PUBLIC_DIAGNOSTIC'));
});
test('browser binds readiness result validation to the pending method',async()=>{
 const previous=globalThis.window;let listener,sends=0;
 globalThis.window={addEventListener(){},chrome:{webview:{addEventListener(_name,fn){listener=fn;},postMessage(message){sends++;queueMicrotask(()=>listener({data:{channel:message.channel,id:message.id,ok:true,result:message.method==='enroll'?{...enrollment(),liveAuthorized:true}:{}}}));}}}};
 try{
  const bridge=await import('../../account-authentication-host/wwwroot/native-trading-bridge.mjs?I_Mortal_result_schema_test');
  for(const method of ['enroll','status'])await assert.rejects(bridge.nativeTradingRequest(method,{}),error=>error.code==='TEE_PROTECTED_EXECUTION_UNCERTAIN');
  assert.equal(sends,2);
 }finally{if(previous===undefined)delete globalThis.window;else globalThis.window=previous;}
});
