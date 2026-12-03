// I_Mortal unsigned in-memory stream fixtures. No credentials, files or signer.
import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable,Writable} from 'node:stream';
import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {serveModelReceiverChannel} from '../src/model-receiver-channel.mjs';
const denied=/^Error: PROTECTED_MODEL_CHANNEL_REQUIRED$/;
const request='public fixture';
const command={protocol:'imortal-model-completion-command-v1',requestId:'11111111-1111-1111-1111-111111111111',requestDigest:createHash('sha256').update(request).digest('hex'),request};
const peer=Object.freeze({fixture:true});
const response=()=>({protocol:'imortal-model-completion-result-v1',requestId:command.requestId,requestDigest:command.requestDigest,caller:{accountId:'fixture'},data:{publicResult:true}});
function fixture(t){
 let wall=100000,tick=100,writes='',calls=0,releases=0,admissions=0;
 t.mock.method(Date,'now',()=>wall);t.mock.method(performance,'now',()=>tick);
 const input=Readable.from([Buffer.from(JSON.stringify(command)+'\n')]);
 const output=new Writable({write(bytes,encoding,done){writes+=bytes;done();}});
 const acquire=context=>({peer,wireSha256:context.wireSha256,expiresAt:wall+10000,release(){releases++;}});
 const options={input,output,admitMessage:async context=>{admissions++;return acquire(context);},receive:async()=>{calls++;return response();}};
 return {options,acquire,setTick:value=>{tick=value;},setWall:value=>{wall=value;},
  run:()=>serveModelReceiverChannel(options),get writes(){return writes;},get calls(){return calls;},
  get releases(){return releases;},get admissions(){return admissions;}};
}
test('I_Mortal stable channel clocks preserve a public frame and release once',async t=>{
 const f=fixture(t);assert.deepEqual(await f.run(),{completed:1});assert.equal(f.calls,1);assert.equal(f.releases,1);assert.equal(JSON.parse(f.writes).requestId,command.requestId);
});
test('I_Mortal elapsed channel lifetime denies admission despite frozen wall time',async t=>{
 const f=fixture(t);f.options.admitMessage=async context=>{f.setTick(30100);return f.acquire(context);};
 await assert.rejects(f.run(),denied);assert.equal(f.calls,0);assert.equal(f.releases,1);assert.equal(f.writes,'');
});
test('I_Mortal short admission lease expires during its own callback',async t=>{
 const f=fixture(t);f.options.admitMessage=async context=>{const lease=f.acquire(context);lease.expiresAt=101000;f.setTick(1200);return lease;};
 await assert.rejects(f.run(),denied);assert.equal(f.calls,0);assert.equal(f.releases,1);assert.equal(f.writes,'');
});
test('I_Mortal response after monotonic lease expiry is never written',async t=>{
 const f=fixture(t);f.options.receive=async()=>{f.setTick(10200);return response();};
 await assert.rejects(f.run(),denied);assert.equal(f.releases,1);assert.equal(f.writes,'');
});
test('I_Mortal wall-clock rollback during a channel receive withholds output',async t=>{
 const f=fixture(t);f.options.receive=async()=>{f.setWall(99999);return response();};
 await assert.rejects(f.run(),denied);assert.equal(f.releases,1);assert.equal(f.writes,'');
});
for(const value of [NaN,Infinity,-1,99])test(`I_Mortal channel invalid or regressed elapsed clock ${value} denies`,async t=>{
 const f=fixture(t);f.options.receive=async()=>{f.setTick(value);return response();};
 await assert.rejects(f.run(),denied);assert.equal(f.releases,1);assert.equal(f.writes,'');
});
test('I_Mortal invalid initial elapsed clock closes streams without admission',async t=>{
 const f=fixture(t);f.setTick(NaN);await assert.rejects(f.run(),denied);assert.equal(f.admissions,0);assert.equal(f.releases,0);assert.equal(f.writes,'');assert.equal(f.options.input.destroyed,true);assert.equal(f.options.output.destroyed,true);
});
