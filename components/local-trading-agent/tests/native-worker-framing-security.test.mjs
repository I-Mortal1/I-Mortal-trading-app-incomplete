import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {serveNativeWorker} from '../src/native-worker.mjs';
const run=async(input,dispatch=async()=>({ok:true}),output={write:()=>true})=>serveNativeWorker({input,dispatch,output});
test('oversized frame is denied before a concatenation allocation',async()=>{
 const original=Buffer.concat;let largest=0,calls=0;
 Buffer.concat=function(parts,...args){largest=Math.max(largest,parts.reduce((n,p)=>n+p.length,0));return original.call(this,parts,...args);};
 try{await assert.rejects(run([Buffer.alloc(32769,120)],async()=>{calls++;return {}; }));}
 finally{Buffer.concat=original;}
 assert.equal(calls,0);assert(largest<=32768);
});
test('invalid UTF-8 cannot be normalized into a different accepted request',async()=>{
 let calls=0;const invalid=Buffer.from([123,34,120,34,58,34,255,34,125,10]);
 await assert.rejects(run([invalid],async()=>{calls++;return {ok:true};}),/INVALID_NATIVE_REQUEST/);assert.equal(calls,0);
});
test('coalesced requests and split multibyte text are processed exactly once',async()=>{
 const bytes=Buffer.from('{"text":"é"}\n{"text":"two"}\n');let messages=[];
 await run([bytes.subarray(0,10),bytes.subarray(10)],async value=>{messages.push(value.text);return {ok:true};});
 assert.deepEqual(messages,['é','two']);
});
test('drain completion removes the paired error and close listeners',async()=>{
 const out=new EventEmitter();out.write=()=>{queueMicrotask(()=>out.emit('drain'));return false;};
 await run(['{}\n{}\n'],async()=>({ok:true}),out);
 assert.equal(out.listenerCount('error'),0);assert.equal(out.listenerCount('close'),0);assert.equal(out.listenerCount('drain'),0);
});
test('closed output rejects rather than waiting forever',async()=>{
 const out=new EventEmitter();out.write=()=>{queueMicrotask(()=>out.emit('close'));return false;};
 const result=await Promise.race([run(['{}\n'],async()=>({ok:true}),out).then(()=> 'resolved',e=>e.message),new Promise(resolve=>setTimeout(resolve,100,'hung'))]);
 assert.equal(result,'NATIVE_OUTPUT_CLOSED');assert.equal(out.listenerCount('drain'),0);
});
test('unsupported chunk objects are rejected without conversion callbacks',async()=>{
 let calls=0;const input={valueOf(){calls++;return 'x';},toString(){calls++;return '{}\n';}};
 await assert.rejects(run([input]),/INVALID_NATIVE_REQUEST/);assert.equal(calls,0);
});
test('a frame exactly at the byte limit is accepted',async()=>{
 let calls=0;const wire=JSON.stringify({v:'x'.repeat(32760)});assert.equal(Buffer.byteLength(wire),32768);
 await run([Buffer.from(wire+'\n')],async()=>{calls++;return {ok:true};});assert.equal(calls,1);
});
test('split frames exceeding the limit are denied before concatenation',async()=>{
 const original=Buffer.concat;let largest=0,calls=0;
 Buffer.concat=function(parts,...args){largest=Math.max(largest,parts.reduce((n,p)=>n+p.length,0));return original.call(this,parts,...args);};
 try{await assert.rejects(run([Buffer.alloc(32768,120),Buffer.from('x\n')],async()=>{calls++;return {}; }));}
 finally{Buffer.concat=original;}
 assert.equal(calls,0);assert(largest<=32768);
});
test('a coalesced chunk larger than one frame limit retains all valid requests',async()=>{
 let calls=0;await run([Buffer.from('{}\n'.repeat(12000))],async()=>{calls++;return {ok:true};});assert.equal(calls,12000);
});
test('partial final frame is not dispatched',async()=>{
 let calls=0;await assert.rejects(run(['{"v":1}'],async()=>{calls++;return {ok:true};}),/INCOMPLETE_NATIVE_REQUEST/);assert.equal(calls,0);
});
