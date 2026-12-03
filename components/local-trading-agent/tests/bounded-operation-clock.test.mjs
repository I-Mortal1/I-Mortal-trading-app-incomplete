// I_Mortal MOCK monotonic clock: software budget arithmetic, not trusted time proof.
import {mock,test} from 'node:test';
import assert from 'node:assert/strict';
let now=0;
mock.module('node:perf_hooks',{namedExports:{performance:{now:()=>now}}});
const {I_MortalBoundedOperation}=await import('../src/bounded-operation.mjs');
const {I_MortalSerialQueue}=await import('../src/serial-queue.mjs');
test('aggregate ninety-second budget denies later phases without invoking them',async()=>{
 now=0;const operation=new I_MortalBoundedOperation();let calls=0;
 now=89999;assert.equal((await operation.wait(()=>true)).value,true);now=90000;
 await assert.rejects(operation.wait(()=>{calls++;return true;}),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(calls,0);
});
test('a synchronous callback crossing the aggregate deadline cannot return success',async()=>{
 now=0;const operation=new I_MortalBoundedOperation();await assert.rejects(operation.wait(()=>{now=90001;return true;}),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);
});
test('a synchronous callback crossing its phase deadline is denied below the aggregate limit',async()=>{
 now=0;const operation=new I_MortalBoundedOperation();await assert.rejects(operation.wait(()=>{now=15001;return true;}),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);
});
test('a Promise returned after phase overrun is observed and cannot return success',async()=>{
 now=0;const operation=new I_MortalBoundedOperation();await assert.rejects(operation.wait(async()=>{now=15001;throw {get message(){throw Error('must not read');}};}),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);
});
test('queue checks elapsed admission deadline before running even if its timer has not fired',async()=>{
 now=0;const queue=new I_MortalSerialQueue();let calls=0;
 const pending=queue.run('ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED',()=>{calls++;return true;});now=15001;
 await assert.rejects(pending,/ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(calls,0);
});
