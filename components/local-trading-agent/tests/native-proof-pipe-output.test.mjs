import {publicTradingProofMessage} from './proof-challenge-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
import {EventEmitter} from 'node:events';
import {performance} from 'node:perf_hooks';
import {serveNativeProofPipe} from '../src/native-proof-pipe.mjs';
const id='11111111-1111-4111-8111-111111111111',request=()=>JSON.stringify({message:{id}})+'\n';
const flush=()=>new Promise(resolve=>setImmediate(resolve));
test('duplex stalled output expires and removes listeners',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});const input=new PassThrough();t.after(()=>input.destroy());
 let started;const wrote=new Promise(resolve=>{started=resolve;});const output=new EventEmitter();output.write=()=>{started();return false;};
 const result=serveNativeProofPipe({input,output,dispatch:async()=>({ok:true})}).then(()=> 'resolved',e=>e.message);
 input.write(request());await wrote;t.mock.timers.tick(5001);await flush();
 assert.equal(await Promise.race([result,flush().then(()=> 'pending')]),'NATIVE_OUTPUT_DEADLINE');
 for(const name of ['drain','error','close'])assert.equal(output.listenerCount(name),0);
});
test('incoming proof remains readable while its outbound request awaits drain',async()=>{
 const input=new PassThrough(),output=new EventEmitter();let writes=0,proved=false;
 output.write=wire=>{const frame=JSON.parse(wire);writes++;
  if(frame.channel==='imortal.trading-proof.v1'){
   queueMicrotask(()=>input.write(JSON.stringify({channel:frame.channel,id:frame.id,parentRequestId:id,ok:true,signatureBase64:Buffer.alloc(64,7).toString('base64')})+'\n'));return false;
  }
  input.end();return true;
 };
 const serving=serveNativeProofPipe({input,output,onReady:async api=>async()=>{
  const proof=await api.proveTradingDevicePossession('device',publicTradingProofMessage());proved=proof.length===64;
  queueMicrotask(()=>output.emit('drain'));return {ok:true};
 }});
 input.write(request());await serving;assert.equal(proved,true);assert.equal(writes,2);
 for(const name of ['drain','error','close'])assert.equal(output.listenerCount(name),0);
});
test('duplex write closure is terminal and does not forward error text',async t=>{
 const input=new PassThrough();t.after(()=>input.destroy());const output=new EventEmitter();
 output.write=()=>{output.destroyed=true;return false;};
 const result=serveNativeProofPipe({input,output,dispatch:async()=>({ok:true})}).then(()=> 'resolved',e=>e.message);
 input.write(request());await flush();
 assert.equal(await Promise.race([result,flush().then(()=> 'pending')]),'NATIVE_OUTPUT_CLOSED');
});
test('proof flood is bounded and pending callbacks retire on stalled output',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});const input=new PassThrough();t.after(()=>input.destroy());
 let started,writes=0,outcomes;const wrote=new Promise(resolve=>{started=resolve;});
 const output=new EventEmitter();output.write=()=>{writes++;started();return false;};
 const result=serveNativeProofPipe({input,output,onReady:async api=>async()=>{
  outcomes=await Promise.allSettled(Array.from({length:20},()=>api.proveTradingDevicePossession('device',publicTradingProofMessage())));
  return {ok:true};
 }}).then(()=> 'resolved',e=>e.message);
 input.write(request());await wrote;t.mock.timers.tick(5001);await flush();
 assert.equal(await Promise.race([result,flush().then(()=> 'pending')]),'NATIVE_OUTPUT_DEADLINE');
 assert.equal(writes,1);assert.equal(outcomes.length,20);assert(outcomes.every(r=>r.status==='rejected'));
 for(const name of ['drain','error','close'])assert.equal(output.listenerCount(name),0);
});
test('time spent inside write cannot reset the enqueue deadline',async t=>{
 let now=0;t.mock.method(performance,'now',()=>now);
 const input=new PassThrough();t.after(()=>input.destroy());const output=new EventEmitter();
 output.write=()=>{now=6000;return true;};
 const result=serveNativeProofPipe({input,output,dispatch:async()=>({ok:true})}).then(()=> 'resolved',e=>e.message);
 input.write(request());await flush();
 assert.equal(await Promise.race([result,flush().then(()=> 'pending')]),'NATIVE_OUTPUT_DEADLINE');
});
