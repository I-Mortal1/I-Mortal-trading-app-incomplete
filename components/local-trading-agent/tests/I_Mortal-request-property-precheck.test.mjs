import test from 'node:test';
import assert from 'node:assert/strict';
import {snapshotNativeEnvelope,snapshotAgentEnvelope} from '../src/native-request-snapshot.mjs';
const request=()=>({sourceOrigin:'https://wallet.example',message:{method:'status',payload:{}}});
test('I_Mortal excessive object width is rejected for manual and agent requests',()=>{
 const input=request();input.message.payload=Object.fromEntries(Array.from({length:4097},(_,i)=>['k'+i,undefined]));
 assert.throws(()=>snapshotNativeEnvelope(input),/INVALID_NATIVE_REQUEST/);
 assert.throws(()=>snapshotAgentEnvelope({message:input.message}),/INVALID_NATIVE_REQUEST/);
});
test('I_Mortal wide wrappers reject accessors without invocation',()=>{
 let calls=0;const input=request();
 for(let i=0;i<20;i++)Object.defineProperty(input,'extra'+i,{enumerable:true,get(){calls++;throw Error('untrusted');}});
 assert.throws(()=>snapshotNativeEnvelope(input),/INVALID_NATIVE_REQUEST/);
 assert.throws(()=>snapshotAgentEnvelope(input),/INVALID_NATIVE_REQUEST/);
 assert.equal(calls,0);
});
test('I_Mortal dense arrays and ordinary objects remain immutable',()=>{
 const input=request();input.message.payload={assets:['ETH','USDC'],optional:undefined};
 const result=snapshotNativeEnvelope(input);
 assert.deepEqual(result.message.payload,{assets:['ETH','USDC']});
 assert(Object.isFrozen(result.message.payload.assets));
});
test('I_Mortal proxy enumeration is rejected before its traps can run',()=>{
 let calls=0;const proxy=new Proxy({},{ownKeys(){calls++;throw Error('untrusted');}});
 assert.throws(()=>snapshotNativeEnvelope(proxy),/INVALID_NATIVE_REQUEST/);
 assert.throws(()=>snapshotAgentEnvelope(proxy),/INVALID_NATIVE_REQUEST/);
 const input=request();input.message.payload=proxy;
 assert.throws(()=>snapshotNativeEnvelope(input),/INVALID_NATIVE_REQUEST/);
 assert.equal(calls,0);
});
