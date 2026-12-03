// I_Mortal public synthetic grant metadata; no private keys or signing.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {I_MortalGrantSnapshot} from '../src/grant-snapshot.mjs';
test('grant snapshot detaches and freezes nested approval and signer metadata',()=>{
 const source={version:3,delegatedSigner:{provider:'1claw',keyRef:'public-reference'},deviceApproval:{version:1,signature:'public-signature'},limits:['1','2']};
 const copy=I_MortalGrantSnapshot(source);source.delegatedSigner.keyRef='changed';source.limits.push('3');
 assert.equal(copy.delegatedSigner.keyRef,'public-reference');assert.deepEqual(copy.limits,['1','2']);
 assert(Object.isFrozen(copy));assert(Object.isFrozen(copy.deviceApproval));assert(Object.isFrozen(copy.delegatedSigner));assert(Object.isFrozen(copy.limits));
});
test('snapshot preserves signed JSON values without rewriting case or strings',()=>{
 const source={version:3,market:'xyz:ABC/USDC',amount:'0001',signature:'PUBLIC-Mixed-Case',zero:0,enabled:false,nullable:null};
 assert.deepEqual(JSON.parse(JSON.stringify(I_MortalGrantSnapshot(source))),source);
});
test('grant accessors, proxy traps and toJSON functions are not executed',()=>{
 let calls=0;const accessor={};Object.defineProperty(accessor,'version',{enumerable:true,get(){calls++;return 3;}});
 for(const value of [accessor,new Proxy({},{get(){calls++;throw Error('active');}}),{toJSON(){calls++;return {};}}])assert.throws(()=>I_MortalGrantSnapshot(value),/INVALID_TRADING_GRANT/);
 assert.equal(calls,0);
});
test('cycles, non-wire values and sparse arrays are rejected',()=>{
 const cycle={};cycle.self=cycle;
 for(const value of [cycle,[],null,{value:Buffer.from('public-fixture')},{value:1n},{value:Infinity},{value:new Array(2)}])assert.throws(()=>I_MortalGrantSnapshot(value),/INVALID_TRADING_GRANT/);
});
test('oversize and overdeep grants fail with only the fixed public error',()=>{
 assert.throws(()=>I_MortalGrantSnapshot({value:'x'.repeat(32768)}),/^Error: INVALID_TRADING_GRANT$/);
 let value={};for(let i=0;i<26;i++)value={value};assert.throws(()=>I_MortalGrantSnapshot(value),/INVALID_TRADING_GRANT/);
});
