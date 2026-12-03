import {publicTradingProofMessage} from './proof-challenge-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {AsyncResource} from 'node:async_hooks';
import {PassThrough,Writable} from 'node:stream';
import {serveNativeProofPipe} from '../src/native-proof-pipe.mjs';
const id='11111111-1111-4111-8111-111111111111',request=()=>JSON.stringify({message:{id}})+'\n';
function answer(input,frame){queueMicrotask(()=>input.write(JSON.stringify({channel:frame.channel,id:frame.id,parentRequestId:id,ok:true,signatureBase64:Buffer.alloc(64,7).toString('base64')})+'\n'));}
test('old async context cannot borrow a later request with the same public ID',async()=>{
 const input=new PassThrough();let stale,requests=0,replies=0,proofWrites=0,denied=false;
 const output=new Writable({write(chunk,_,done){const frame=JSON.parse(chunk.toString());
  if(frame.channel==='imortal.trading-proof.v1'){proofWrites++;answer(input,frame);}
  else if(++replies===1)setImmediate(()=>input.write(request()));else input.end();done();
 }});
 const serving=serveNativeProofPipe({input,output,onReady:async api=>async()=>{
  if(++requests===1)stale=AsyncResource.bind(()=>api.proveTradingDevicePossession('device',publicTradingProofMessage()));
  else try{await stale();}catch{denied=true;}
  return {ok:true};
 }});
 input.write(request());await serving;assert.equal(denied,true);assert.equal(proofWrites,0);assert.equal(replies,2);
});
test('async context from another pipe cannot borrow an equal public ID',async()=>{
 const first=new PassThrough(),second=new PassThrough();let otherApi,stale,denied=false,proofWrites=0;
 const outputB=new Writable({write(chunk,_,done){const frame=JSON.parse(chunk.toString());if(frame.channel==='imortal.trading-proof.v1'){proofWrites++;answer(second,frame);}else second.end();done();}});
 const servingB=serveNativeProofPipe({input:second,output:outputB,onReady:async api=>{otherApi=api;return async()=>{try{await stale();}catch{denied=true;}return {ok:true};};}});
 const outputA=new Writable({write(_,__,done){setImmediate(()=>{first.end();second.write(request());});done();}});
 const servingA=serveNativeProofPipe({input:first,output:outputA,dispatch:async()=>{stale=AsyncResource.bind(()=>otherApi.proveTradingDevicePossession('device',publicTradingProofMessage()));return {ok:true};}});
 first.write(request());await Promise.all([servingA,servingB]);assert.equal(denied,true);assert.equal(proofWrites,0);
});
test('fresh invocations may reuse a public ID without exporting the private token',async()=>{
 const input=new PassThrough();let replies=0,proofs=0;
 const output=new Writable({write(chunk,_,done){const frame=JSON.parse(chunk.toString());if(frame.channel==='imortal.trading-proof.v1'){
  assert.equal(frame.parentRequestId,id);assert.equal(Object.keys(frame).sort().join(','),'channel,id,method,parentRequestId,payload');proofs++;answer(input,frame);
 }else if(++replies===1)setImmediate(()=>input.write(request()));else input.end();done();}});
 const serving=serveNativeProofPipe({input,output,onReady:async api=>async()=>{await api.proveTradingDevicePossession('device',publicTradingProofMessage());return {ok:true};}});
 input.write(request());await serving;assert.equal(proofs,2);assert.equal(replies,2);
});
