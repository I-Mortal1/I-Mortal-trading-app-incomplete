// I_Mortal timer/lifecycle fixtures; no authorization, signing or providers.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {AsyncLocalStorage} from 'node:async_hooks';
import {I_MortalBoundedOperation} from '../src/bounded-operation.mjs';
const denied=/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/;
test('ordinary values are boxed without assimilating foreign thenables',async()=>{
 const operation=new I_MortalBoundedOperation();let reads=0;const value={get then(){reads++;throw Error('active');}};
 const boxed=await operation.wait(()=>value);assert.equal(boxed.value,value);assert(Object.isFrozen(boxed));assert.equal(reads,0);operation.retire();
});
test('ordinary async-local promises resolve without reading private context',async()=>{
 const operation=new I_MortalBoundedOperation(),local=new AsyncLocalStorage();
 await local.run({publicId:'public-fixture'},async()=>{const {value}=await operation.wait(async()=>local.getStore().publicId);assert.equal(value,'public-fixture');});operation.retire();
});
test('callback rejection is fixed without inspecting diagnostic properties',async()=>{
 const operation=new I_MortalBoundedOperation();let reads=0;
 await assert.rejects(operation.wait(async()=>{throw {get message(){reads++;throw Error('active');}};}),denied);assert.equal(reads,0);assert.throws(()=>operation.assertCurrent(),denied);
});
test('hung phase expires and late rejection cannot reactivate the operation',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const operation=new I_MortalBoundedOperation();let reject;
 const pending=operation.wait(()=>new Promise((yes,no)=>{reject=no;})),rejection=assert.rejects(pending,denied);
 context.mock.timers.tick(15000);await rejection;reject({get message(){throw Error('must not read');}});await Promise.resolve();assert.throws(()=>operation.assertCurrent(),denied);
});
test('retirement rejects pending work and denies later callbacks without invoking them',async()=>{
 const operation=new I_MortalBoundedOperation();let calls=0;
 const pending=operation.wait(()=>new Promise(()=>{})),rejection=assert.rejects(pending,denied);operation.retire();await rejection;
 await assert.rejects(operation.wait(()=>{calls++;return true;}),denied);assert.equal(calls,0);
});
test('nonordinary Promise accessors are denied without reading them',async()=>{
 const operation=new I_MortalBoundedOperation();let reads=0;const promise=new Promise(()=>{});Object.defineProperty(promise,'constructor',{get(){reads++;throw Error('active');}});
 await assert.rejects(operation.wait(()=>promise),denied);assert.equal(reads,0);
});
test('void write contract accepts synchronous and ordinary asynchronous completion',async()=>{
 const operation=new I_MortalBoundedOperation();assert.equal(await operation.waitVoid(()=>{}),undefined);assert.equal(await operation.waitVoid(async()=>{}),undefined);operation.retire();
});
test('nonvoid or foreign-thenable write acknowledgments retire the operation without hooks',async()=>{
 let reads=0;for(const value of [true,{}, {get then(){reads++;throw Error('active');}}]){
  const operation=new I_MortalBoundedOperation();await assert.rejects(operation.waitVoid(()=>value),denied);assert.throws(()=>operation.assertCurrent(),denied);
 }
 const operation=new I_MortalBoundedOperation();await assert.rejects(operation.waitVoid(async()=>true),denied);assert.throws(()=>operation.assertCurrent(),denied);assert.equal(reads,0);
});
test('void write timeout cannot become a late success',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const operation=new I_MortalBoundedOperation();let release;
 const pending=operation.waitVoid(()=>new Promise(resolve=>{release=resolve;})),denial=assert.rejects(pending,denied);context.mock.timers.tick(15000);await denial;
 release();await Promise.resolve();assert.throws(()=>operation.assertCurrent(),denied);
});
