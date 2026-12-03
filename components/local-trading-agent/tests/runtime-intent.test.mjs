// I_Mortal synthetic request ownership tests, not transaction authorization.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {I_MortalLimitIntent,I_MortalSwapRequest} from '../src/runtime-intent.mjs';
const limit=()=>({id:'public-id',market:'A/B',side:'buy',amount:'1',price:'2'});
const swap=()=>({id:'public-id',amountIn:'1',slippageBps:1,deadline:5000,action:'sell'});
test('limit intent is detached and frozen without changing string values',()=>{
 const source=limit(),copy=I_MortalLimitIntent(source);source.amount='99';assert.equal(copy.amount,'1');assert.equal(copy.market,'A/B');assert(Object.isFrozen(copy));
});
test('swap values and action are detached and frozen',()=>{
 const source=swap(),copy=I_MortalSwapRequest(source);source.action='swap';source.deadline=9000;assert.equal(copy.action,'sell');assert.equal(copy.deadline,5000);assert(Object.isFrozen(copy));
});
test('request getters, proxy traps and coercion hooks cannot execute',()=>{
 let reads=0;const source=limit();Object.defineProperty(source,'amount',{enumerable:true,get(){reads++;return '1';}});
 for(const value of [source,new Proxy(limit(),{get(){reads++;throw Error('active');}}),{...limit(),amount:{toString(){reads++;return '1';}}}])assert.throws(()=>I_MortalLimitIntent(value),/UNAUTHORIZED_ORDER/);
 assert.equal(reads,0);
});
test('unknown fields, symbols and inherited fields are denied',()=>{
 for(const value of [{...limit(),extra:'unrequested'},Object.assign(Object.create(limit()),{}),{...limit(),[Symbol('extra')]:1}])assert.throws(()=>I_MortalLimitIntent(value),/UNAUTHORIZED_ORDER/);
 assert.throws(()=>I_MortalSwapRequest({...swap(),extra:'unrequested'}),/SWAP_LIMIT_EXCEEDED/);
});
test('invalid numeric fields and actions cannot enter swap queue',()=>{
 for(const patch of [{slippageBps:'1'},{slippageBps:101},{deadline:Infinity},{deadline:-1},{deadline:{}},{action:'other'}])assert.throws(()=>I_MortalSwapRequest({...swap(),...patch}),/SWAP_LIMIT_EXCEEDED/);
});
test('optional deadline remains absent and strings are bounded primitives',()=>{
 const source=swap();delete source.deadline;delete source.action;assert.deepEqual(I_MortalSwapRequest(source),source);
 assert.throws(()=>I_MortalLimitIntent({...limit(),amount:'x'.repeat(2049)}),/UNAUTHORIZED_ORDER/);
 assert.throws(()=>I_MortalLimitIntent({...limit(),price:null}),/UNAUTHORIZED_ORDER/);
});
