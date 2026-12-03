import test from 'node:test';
import assert from 'node:assert/strict';
import {allowsNativeSigningRequest} from '../src/native-signing-route-policy.mjs';
const method='chat-transaction-prepare';
test('I_Mortal route validation rejects getters at every input level',()=>{
 let calls=0;
 for(const level of ['payload','intent','field']){
  const payload={intent:{action:'send',amount:'1'}};
  const object=level==='field'?payload.intent:payload;
  Object.defineProperty(object,level==='field'?'action':level==='intent'?'intent':'extra',{enumerable:true,get(){calls++;throw Error('untrusted');}});
  assert.equal(allowsNativeSigningRequest(method,payload),false);
 }
 assert.equal(calls,0);
});
test('I_Mortal route validation rejects proxies without invoking traps',()=>{
 let calls=0;const proxy=new Proxy({},{get(){calls++;throw Error();},getPrototypeOf(){calls++;throw Error();},ownKeys(){calls++;throw Error();}});
 for(const payload of [proxy,{intent:proxy},{intent:{action:proxy}}])assert.equal(allowsNativeSigningRequest(method,payload),false);
 assert.equal(calls,0);
});
test('I_Mortal route validation rejects hidden and symbol properties',()=>{
 for(const key of ['hidden',Symbol('extra')]){
  const payload={intent:{action:'send'}};Object.defineProperty(payload,key,{value:'untrusted',enumerable:false});
  assert.equal(allowsNativeSigningRequest(method,payload),false);
 }
});
test('I_Mortal route validation preserves ordinary manual and agent requests',()=>{
 assert.equal(allowsNativeSigningRequest(method,{intent:{action:'send',amount:'1'}}),true);
 assert.equal(allowsNativeSigningRequest('agent-start',{connectionId:'11111111-1111-4111-8111-111111111111'}),true);
 assert.equal(allowsNativeSigningRequest('chat-agent-start',{selection:{action:'start',exchangeId:'uniswap',network:'Ethereum',mode:'paper',tradeExpiry:'1h',market:'ETH/USDC',limits:{maxInputUnits:'1',maxTotalInputUnits:'10',maxSlippageBps:50}}}),true);
});
test('I_Mortal malformed direct data cannot escape as a validation exception',()=>{
 const cyclic={};cyclic.intent=cyclic;
 for(const payload of [null,[],cyclic,{intent:{action:'send',amount:1n}},{intent:{action:'send',amount:'x'.repeat(32769)}}])assert.equal(allowsNativeSigningRequest(method,payload),false);
});
