import test from 'node:test';
import assert from 'node:assert/strict';
import {snapshotNativeEnvelope,snapshotAgentEnvelope} from '../src/native-request-snapshot.mjs';
const request=()=>({sourceOrigin:'https://wallet.example',message:{channel:'imortal.trading.v1',id:'11111111-1111-4111-8111-111111111111',method:'status',payload:{}}});
test('I_Mortal rejects oversized ASCII and multibyte origins',()=>{
 for(const origin of ['x'.repeat(32769),'\u20ac'.repeat(11000),'\u0001'.repeat(6000)]){
  const input=request();input.sourceOrigin=origin;
  assert.throws(()=>snapshotNativeEnvelope(input),/INVALID_NATIVE_REQUEST/);
 }
});
test('I_Mortal rejects oversized values and names in manual and agent envelopes',()=>{
 for(const payload of [{value:'x'.repeat(32769)},{value:'\u20ac'.repeat(11000)},{['x'.repeat(32769)]:1}]){
  const input=request();input.message.payload=payload;
  assert.throws(()=>snapshotNativeEnvelope(input),/INVALID_NATIVE_REQUEST/);
  assert.throws(()=>snapshotAgentEnvelope({message:input.message}),/INVALID_NATIVE_REQUEST/);
 }
});
test('I_Mortal size rejection never invokes message accessors',()=>{
 let calls=0;const input=request();input.sourceOrigin='x'.repeat(32769);
 Object.defineProperty(input.message,'payload',{enumerable:true,get(){calls++;throw Error('untrusted');}});
 assert.throws(()=>snapshotNativeEnvelope(input),/INVALID_NATIVE_REQUEST/);
 assert.equal(calls,0);
});
test('I_Mortal ordinary requests preserve detached immutable wire values',()=>{
 const input=request();input.message.payload={asset:'ETH',page:1,items:['USDC',null,true]};
 const copy=snapshotNativeEnvelope(input);assert.deepEqual(copy,input);
 input.message.payload.items[0]='changed';assert.equal(copy.message.payload.items[0],'USDC');
 assert(Object.isFrozen(copy.message.payload.items));
 assert.deepEqual(snapshotAgentEnvelope({message:copy.message}),{message:copy.message});
});
