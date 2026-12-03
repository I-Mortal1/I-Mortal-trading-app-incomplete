import {publicTradingProofMessage} from './proof-challenge-fixture.mjs';
import test from 'node:test';import assert from 'node:assert/strict';
import {PassThrough,Writable} from 'node:stream';
import {serveNativeProofPipe} from '../src/native-proof-pipe.mjs';
const id='11111111-1111-4111-8111-111111111111';
test('private proof callback stays inside parent request and never returns the signature to web content',async()=>{
 const input=new PassThrough();const frames=[];let proof;
 const output=new Writable({write(chunk,_,done){const value=JSON.parse(chunk.toString());frames.push(value);if(value.channel==='imortal.trading-proof.v1')queueMicrotask(()=>input.write(JSON.stringify({channel:value.channel,id:value.id,parentRequestId:id,ok:true,signatureBase64:Buffer.alloc(64,7).toString('base64')})+'\n'));else input.end();done();}});
 const serving=serveNativeProofPipe({input,output,onReady:async capability=>async envelope=>{proof=await capability.proveTradingDevicePossession('device',publicTradingProofMessage());return {channel:'imortal.trading.v1',id:envelope.message.id,ok:true,result:{deviceAuthenticated:true}};}});
 input.write(JSON.stringify({sourceOrigin:'https://wallet.example',message:{id}})+'\n');await serving;
 assert.equal(proof.length,64);assert.equal(frames.length,2);assert.equal(frames[0].parentRequestId,id);assert.equal(frames[1].signatureBase64,undefined);
});
test('proof reply cannot be injected without a pending native callback',async()=>{
 const input=new PassThrough();const serving=serveNativeProofPipe({input,output:new PassThrough(),dispatch:async()=>({})});
 input.end(JSON.stringify({channel:'imortal.trading-proof.v1',id,parentRequestId:id,ok:true,signatureBase64:Buffer.alloc(64).toString('base64')})+'\n');await assert.rejects(serving,/INVALID_NATIVE_PROOF_REPLY/);
});
test('proof handle requires an accepted signing profile',async()=>{
 const input=new PassThrough();let capability;
 const serving=serveNativeProofPipe({input,output:new PassThrough(),onReady:async api=>{capability=api;assert.equal(api.proveDevicePossession,undefined);return async()=>({});}});
 try {
  await new Promise(resolve=>setImmediate(resolve));
  await assert.rejects(capability.proveTradingDevicePossession('device',Buffer.from('data')),
   /^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);
 } finally {
  input.end();
  await serving;
 }
});
test('parent mismatch stops pipe and rejects the pending possession operation',async()=>{
 const input=new PassThrough();let rejected=false;
 const output=new Writable({write(chunk,_,done){const value=JSON.parse(chunk.toString());queueMicrotask(()=>input.write(JSON.stringify({channel:value.channel,id:value.id,parentRequestId:'another-parent',ok:true})+'\n'));done();}});
 const serving=serveNativeProofPipe({input,output,onReady:async capability=>async()=>{try{await capability.proveTradingDevicePossession('device',publicTradingProofMessage());}catch{rejected=true;}return {channel:'imortal.trading.v1',id,ok:false};}});
 input.write(JSON.stringify({message:{id}})+'\n');await assert.rejects(serving,/INVALID_NATIVE_PROOF_REPLY/);await new Promise(resolve=>setImmediate(resolve));assert.equal(rejected,true);
});
