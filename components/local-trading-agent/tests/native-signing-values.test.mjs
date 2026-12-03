import test from 'node:test';
import assert from 'node:assert/strict';
import {allowsNativeSigningRequest} from '../src/native-signing-route-policy.mjs';
import {createWorkerDispatcher} from '../src/native-worker.mjs';
const id='11111111-1111-4111-8111-111111111111';
for(const [name,method,payload] of [
 ['execute-array','chat-transaction-execute',{requestId:[]}],
 ['execute-text','chat-transaction-execute',{requestId:'bad'}],
 ['agent-number','agent-start',{connectionId:1}],
 ['selection-array','chat-agent-start',{selection:[]}],
 ['intent-number','chat-transaction-prepare',{intent:{action:'send',amount:1}}],
 ['intent-object','chat-transaction-prepare',{intent:{action:'swap',network:{name:'Ethereum'}}}],
 ['intent-empty','chat-transaction-prepare',{intent:{action:'send',recipient:''}}],
 ['intent-long','chat-transaction-prepare',{intent:{action:'send',recipient:'x'.repeat(2049)}}],
])test('typed signing denial '+name+' precedes release and session hooks',async()=>{
 assert.equal(allowsNativeSigningRequest(method,payload),false);let calls=0;
 const dispatch=createWorkerDispatcher({allowedOrigin:'https://wallet.example',service:{},nativeHost:{requestTradingAuthorization:async()=>null},getSession:async()=>{calls++;return 'native';},verifyReleaseCurrent:async()=>{calls++;return true;}});
 const reply=await dispatch({sourceOrigin:'https://wallet.example',message:{channel:'imortal.trading.v1',id,method,payload}});
 assert.equal(reply?.ok,false);assert.equal(reply.error,'SIGNING_ROUTE_REQUIRED');assert.equal(calls,0);
});
test('typed signing shapes remain routing only and accept valid public values',()=>{
 for(const [method,payload] of [['chat-transaction-execute',{requestId:id}],['agent-start',{connectionId:id}],['chat-agent-start',{selection:{}}],['chat-transaction-prepare',{intent:{action:'send',network:'Ethereum',asset:'native',amount:'1'}}]])
  assert.equal(allowsNativeSigningRequest(method,payload),true);
});
