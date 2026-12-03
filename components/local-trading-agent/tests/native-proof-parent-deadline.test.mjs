import {publicTradingProofMessage} from './proof-challenge-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {PassThrough,Writable} from 'node:stream';
import {serveNativeProofPipe} from '../src/native-proof-pipe.mjs';
const id='11111111-1111-4111-8111-111111111111',request=()=>JSON.stringify({message:{id}})+'\n';
function response(frame){return JSON.stringify({channel:frame.channel,id:frame.id,parentRequestId:id,ok:true,signatureBase64:Buffer.alloc(64,7).toString('base64')})+'\n';}
test('late proof reply is denied even when its timer callback has not run',async t=>{
 let now=0;t.mock.method(performance,'now',()=>now);const input=new PassThrough();let accepted=false;
 const output=new Writable({write(chunk,_,done){const frame=JSON.parse(chunk.toString());if(frame.channel==='imortal.trading-proof.v1')setImmediate(()=>{now=90001;input.write(response(frame));});else input.end();done();}});
 const result=serveNativeProofPipe({input,output,onReady:async api=>async()=>{try{await api.proveTradingDevicePossession('device',publicTradingProofMessage());accepted=true;}catch{}return {ok:true};}});
 input.write(request());await assert.rejects(result);assert.equal(accepted,false);
});
test('a parent cannot open a fresh proof after its original deadline',async t=>{
 let now=0;t.mock.method(performance,'now',()=>now);const input=new PassThrough();let ready,resume,writes=0;
 const started=new Promise(r=>{ready=r;}),wait=new Promise(r=>{resume=r;});
 const output=new Writable({write(chunk,_,done){const frame=JSON.parse(chunk.toString());if(frame.channel==='imortal.trading-proof.v1'){writes++;setImmediate(()=>input.write(response(frame)));}else input.end();done();}});
 const result=serveNativeProofPipe({input,output,onReady:async api=>async()=>{ready();await wait;try{await api.proveTradingDevicePossession('device',publicTradingProofMessage());}catch{}return {ok:true};}});
 input.write(request());await started;now=90001;resume();await assert.rejects(result);assert.equal(writes,0);
});
test('a second proof does not renew the original parent deadline',async t=>{
 let now=0;t.mock.method(performance,'now',()=>now);const input=new PassThrough();let attempts=0,accepted=0;
 const output=new Writable({write(chunk,_,done){const frame=JSON.parse(chunk.toString());if(frame.channel==='imortal.trading-proof.v1'){const n=++attempts;setImmediate(()=>{now=n===1?80000:90001;input.write(response(frame));});}else input.end();done();}});
 const result=serveNativeProofPipe({input,output,onReady:async api=>async()=>{for(let i=0;i<2;i++)try{await api.proveTradingDevicePossession('device',publicTradingProofMessage());accepted++;}catch{}return {ok:true};}});
 input.write(request());await assert.rejects(result);assert.equal(accepted,1);
});
test('an in-budget proof retains the existing public protocol',async t=>{
 let now=0;t.mock.method(performance,'now',()=>now);const input=new PassThrough();let accepted=false;
 const output=new Writable({write(chunk,_,done){const frame=JSON.parse(chunk.toString());if(frame.channel==='imortal.trading-proof.v1')setImmediate(()=>{now=89000;input.write(response(frame));});else input.end();done();}});
 const result=serveNativeProofPipe({input,output,onReady:async api=>async()=>{accepted=(await api.proveTradingDevicePossession('device',publicTradingProofMessage())).length===64;return {ok:true};}});
 input.write(request());await result;assert.equal(accepted,true);
});
