// I_Mortal public synthetic identity fields only; projection grants no authority.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {I_MortalTradingCaller} from '../src/trading-caller.mjs';
const owner={accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device'};
test('trading caller preserves explicit delegated constraints in a frozen projection',()=>{
 const source={...owner,authentication:'trading-delegation',grantId:'public-grant',signerAddress:'public-address'};
 const copy=I_MortalTradingCaller(source);source.grantId='changed';assert.equal(copy.grantId,'public-grant');assert.equal(copy.authentication,'trading-delegation');assert(Object.isFrozen(copy));
});
test('caller accessors and proxies cannot execute during projection',()=>{
 let reads=0;const value={...owner};Object.defineProperty(value,'accountId',{get(){reads++;return 'active';}});
 for(const item of [value,new Proxy(owner,{get(){reads++;throw Error('active');}})])assert.throws(()=>I_MortalTradingCaller(item),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);assert.equal(reads,0);
});
test('missing delegated bindings and invalid public identifier fields are denied',()=>{
 for(const value of [{...owner,authentication:'trading-delegation'},{...owner,grantId:{}},{...owner,accountId:''},{...owner,ownerDeviceId:'x'.repeat(257)}])assert.throws(()=>I_MortalTradingCaller(value),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);
 assert.deepEqual(I_MortalTradingCaller(owner),owner);
});
test('unrelated fields are neither read nor retained',()=>{
 let reads=0;const value={...owner};Object.defineProperty(value,'unrelated',{get(){reads++;throw Error('active');}});
 assert.deepEqual(Object.keys(I_MortalTradingCaller(value)),Object.keys(owner));assert.equal(reads,0);
});
