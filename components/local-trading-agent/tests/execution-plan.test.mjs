// I_Mortal public plan fixtures; snapshots are not execution approval.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {I_MortalExecutionPlan} from '../src/execution-plan.mjs';
test('EVM plan and approvals are detached and deeply frozen',()=>{
 const source={plan:{exchangeId:'uniswap',tokenOut:'public-token'},approvals:[{amount:'1'}]},copy=I_MortalExecutionPlan(source);
 source.plan.tokenOut='changed';source.approvals[0].amount='99';assert.equal(copy.plan.tokenOut,'public-token');assert.equal(copy.approvals[0].amount,'1');assert(Object.isFrozen(copy.plan));assert(Object.isFrozen(copy.approvals[0]));
});
test('protected references and serialized Solana bytes preserve public JSON values',()=>{
 for(const source of [{exchangeId:'uniswap',planRef:'public-ref',planDigest:'public-digest'},{transaction:'AQID',intent:{exchangeId:'jupiter'},quote:{requestId:'public-request'}}])assert.deepEqual(JSON.parse(JSON.stringify(I_MortalExecutionPlan(source))),source);
});
test('provider accessors and proxies cannot execute during plan capture',()=>{
 let reads=0;const value={};Object.defineProperty(value,'tokenIn',{enumerable:true,get(){reads++;return 'active';}});
 for(const source of [value,new Proxy({},{get(){reads++;throw Error('active');}})])assert.throws(()=>I_MortalExecutionPlan(source),/INVALID_SWAP_TRANSACTION/);assert.equal(reads,0);
});
test('SDK objects, buffers and non-wire numeric types are denied',()=>{
 for(const source of [{transaction:new class {}},{data:Buffer.from('public')},{amount:1n}])assert.throws(()=>I_MortalExecutionPlan(source),/INVALID_SWAP_TRANSACTION/);
});
test('oversized plan and cycles have only a fixed error',()=>{
 const cycle={};cycle.self=cycle;
 for(const source of [cycle,{data:'x'.repeat(32768)}])assert.throws(()=>I_MortalExecutionPlan(source),/^Error: INVALID_SWAP_TRANSACTION$/);
});
