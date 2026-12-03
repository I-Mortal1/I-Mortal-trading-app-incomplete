// I_Mortal trusted queue software fixtures; no execution/signing authority.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {I_MortalSerialQueue} from '../src/serial-queue.mjs';
const code='ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED';
function deferred(){let resolve;const promise=new Promise(yes=>{resolve=yes;});return {promise,resolve};}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
test('queue preserves serialization until the running callback actually settles',async()=>{
 const queue=new I_MortalSerialQueue(),gate=deferred(),entered=deferred(),events=[];
 const first=queue.run(code,async()=>{events.push('first');entered.resolve();await gate.promise;events.push('first-ended');});await entered.promise;
 const second=queue.run(code,async()=>{events.push('second');return 'public-result';});await tick();assert.deepEqual(events,['first']);gate.resolve();await first;assert.equal(await second,'public-result');assert.deepEqual(events,['first','first-ended','second']);
});
test('expired queue entry cannot execute after a late predecessor completes',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const queue=new I_MortalSerialQueue(),gate=deferred(),entered=deferred();let calls=0;
 const first=queue.run(code,async()=>{entered.resolve();await gate.promise;});await entered.promise;
 const second=queue.run(code,()=>{calls++;}),denial=assert.rejects(second,new RegExp(code));context.mock.timers.tick(15000);await denial;gate.resolve();await first;await tick();assert.equal(calls,0);
});
test('retained expired slots stay bounded until a stalled head drains',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const queue=new I_MortalSerialQueue(),gate=deferred(),entered=deferred();let calls=0;
 const first=queue.run(code,async()=>{entered.resolve();await gate.promise;});await entered.promise;
 const waiting=Array.from({length:32},()=>assert.rejects(queue.run(code,()=>{calls++;}),new RegExp(code)));
 await assert.rejects(queue.run(code,()=>{calls++;}),new RegExp(code));context.mock.timers.tick(15000);await Promise.all(waiting);
 await assert.rejects(queue.run(code,()=>{calls++;}),new RegExp(code));gate.resolve();await first;await tick();assert.equal(calls,0);assert.equal(await queue.run(code,()=> 'fresh'),'fresh');
});
test('callback failure does not poison later admitted queue work or inspect diagnostics',async()=>{
 const queue=new I_MortalSerialQueue();let reads=0;const reason={get message(){reads++;throw Error('active');}};
 await assert.rejects(queue.run(code,async()=>{throw reason;}),value=>value===reason);assert.equal(await queue.run(code,()=>true),true);assert.equal(reads,0);
});
test('invalid queue profile and proxy callback cannot execute hooks',async()=>{
 const queue=new I_MortalSerialQueue();let calls=0;
 await assert.rejects(queue.run('UNREVIEWED_PROFILE',()=>{calls++;}),/TEE_PROTECTED_EXECUTION_UNCERTAIN/);
 await assert.rejects(queue.run(code,new Proxy(()=>{},{apply(){calls++;}})),/TEE_PROTECTED_EXECUTION_UNCERTAIN/);assert.equal(calls,0);
});
