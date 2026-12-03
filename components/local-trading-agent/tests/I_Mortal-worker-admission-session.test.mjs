import test from 'node:test';
import assert from 'node:assert/strict';
import {createWorkerDispatcher} from '../src/native-worker.mjs';
const request={sourceOrigin:'https://wallet.example',message:{channel:'imortal.trading.v1',id:'11111111-1111-4111-8111-111111111111',method:'bankr-chat',payload:{message:'status'}}};
test('session revoked or replaced during release check cannot reach service',async()=>{
 for(const next of [null,Object.freeze({device:'other'})]){
  const initial=Object.freeze({device:'original'});let session=initial,checks=0,calls=0;
  const dispatch=createWorkerDispatcher({allowedOrigin:request.sourceOrigin,nativeHost:{requestTradingAuthorization(){}},getSession:async()=>session,verifyReleaseCurrent:async()=>{if(++checks===2)session=next;return true;},service:{bankrChat:async()=>{calls++;return {clarification:true};}}});
  const result=await dispatch(request);
  assert.equal(result.ok,false);assert.equal(result.error,'AUTHENTICATED_NATIVE_SESSION_REQUIRED');assert.equal(calls,0);
 }
});
test('stable current session retains legitimate public-data operation',async()=>{
 const session=Object.freeze({device:'original'});let calls=0;
 const dispatch=createWorkerDispatcher({allowedOrigin:request.sourceOrigin,nativeHost:{requestTradingAuthorization(){}},getSession:async()=>session,verifyReleaseCurrent:async()=>true,service:{bankrChat:async current=>{assert.equal(current,session);calls++;return {clarification:true};}}});
 assert.equal((await dispatch(request)).ok,true);assert.equal(calls,1);
});
