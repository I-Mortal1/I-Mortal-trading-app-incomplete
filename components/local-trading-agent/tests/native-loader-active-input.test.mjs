import test from 'node:test';
import assert from 'node:assert/strict';
import {loadNativeRuntime} from '../src/native-worker.mjs';

test('loader rejects top-level configuration accessors without invoking them',async()=>{
 let calls=0;const input={};Object.defineProperty(input,'runtimeModule',{enumerable:true,get(){calls++;return 'untrusted';}});
 await assert.rejects(loadNativeRuntime(input),/INVALID_NATIVE_WORKER_CONFIGURATION/);assert.equal(calls,0);
});
test('loader rejects nested configuration accessors without invoking them',async()=>{
 let calls=0;const execution={};Object.defineProperty(execution,'enabled',{enumerable:true,get(){calls++;return false;}});
 await assert.rejects(loadNativeRuntime({execution}),/INVALID_NATIVE_WORKER_CONFIGURATION/);assert.equal(calls,0);
});
test('loader rejects capability accessors without invoking them',async()=>{
 let calls=0;const capabilities={};Object.defineProperty(capabilities,'runtimeReleaseVerifier',{enumerable:true,get(){calls++;return {};}});
 await assert.rejects(loadNativeRuntime({},capabilities),/INVALID_NATIVE_WORKER_CONFIGURATION/);assert.equal(calls,0);
});
test('loader rejects proxies without calling their traps',async()=>{
 let calls=0;const proxy=new Proxy({},{ownKeys(){calls++;throw Error('active');},get(){calls++;throw Error('active');},getPrototypeOf(){calls++;throw Error('active');}});
 for(const [config,caps] of [[proxy,{}],[{},proxy],[{execution:proxy},{}],[{},{runtimeReleaseVerifier:proxy}]])await assert.rejects(loadNativeRuntime(config,caps),/INVALID_NATIVE_WORKER_CONFIGURATION/);
 assert.equal(calls,0);
});
test('loader rejects custom prototypes, cycles, symbols and hidden properties',async()=>{
 const cyclic={};cyclic.self=cyclic;
 const hidden={};Object.defineProperty(hidden,'runtimeModule',{value:'untrusted'});
 for(const input of [Object.create({execution:{enabled:true}}),cyclic,{[Symbol('hidden')]:1},hidden])await assert.rejects(loadNativeRuntime(input),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('loader bounds configuration size and depth before filesystem access',async()=>{
 const deep={};let item=deep;for(let i=0;i<40;i++)item=item.child={};
 for(const input of [deep,{data:'x'.repeat(2_100_000)},Array(40000).fill(null)])await assert.rejects(loadNativeRuntime(input),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('public activation flags retain production denial',async()=>{
 await assert.rejects(loadNativeRuntime({execution:{enabled:true,ownerKeyPolicy:'isolated'}}),/TEE_PRODUCTION_ACTIVATION_REQUIRED/);
 await assert.rejects(loadNativeRuntime({bankr:{enabled:true}}),/TEE_EXTERNAL_SERVICE_ACTIVATION_REQUIRED/);
});
