import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {serveNativeWorker} from '../src/native-worker.mjs';
test('stalled drain expires with cleanup and never dispatches a second frame',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 let start,calls=0;const wrote=new Promise(resolve=>{start=resolve;});
 const output=new EventEmitter();output.write=()=>{start();return false;};
 const result=serveNativeWorker({input:['{}\n{}\n'],output,dispatch:async()=>{calls++;return {ok:true};}}).then(()=> 'resolved',e=>e.message);
 await wrote;t.mock.timers.tick(5001);
 const actual=await Promise.race([result,new Promise(resolve=>setImmediate(resolve,'pending'))]);
 assert.equal(actual,'NATIVE_OUTPUT_DEADLINE');assert.equal(calls,1);
 for(const name of ['drain','error','close'])assert.equal(output.listenerCount(name),0);
});
test('output closed inside write is detected even without a close event',async()=>{
 const output=new EventEmitter();output.write=()=>{output.destroyed=true;return false;};
 const result=serveNativeWorker({input:['{}\n'],output,dispatch:async()=>({ok:true})}).then(()=> 'resolved',e=>e.message);
 assert.equal(await Promise.race([result,new Promise(resolve=>setImmediate(resolve,'pending'))]),'NATIVE_OUTPUT_CLOSED');
 for(const name of ['drain','error','close'])assert.equal(output.listenerCount(name),0);
});
test('successful drain clears deadline before subsequent requests',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});let writes=0;
 const output=new EventEmitter();output.write=()=>{writes++;queueMicrotask(()=>output.emit('drain'));return false;};
 await serveNativeWorker({input:['{}\n{}\n'],output,dispatch:async()=>({ok:true})});
 t.mock.timers.tick(10000);assert.equal(writes,2);
 for(const name of ['drain','error','close'])assert.equal(output.listenerCount(name),0);
});
test('output errors return a fixed code without forwarding event text',async()=>{
 const output=new EventEmitter();output.write=()=>{queueMicrotask(()=>output.emit('error',Error('SYNTHETIC_EVENT_TEXT')));return false;};
 await assert.rejects(serveNativeWorker({input:['{}\n'],output,dispatch:async()=>({ok:true})}),e=>e.message==='NATIVE_OUTPUT_FAILED');
 for(const name of ['drain','error','close'])assert.equal(output.listenerCount(name),0);
});
