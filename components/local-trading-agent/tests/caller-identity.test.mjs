// I_Mortal public synthetic identity fixtures only.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {I_MortalCallerIdentity} from '../src/caller-identity.mjs';
import {I_MortalAccountLifecycle} from '../src/account-lifecycle.mjs';
const identity=()=>({accountId:'public-account',agentId:'public-agent',ownerDeviceId:'public-device',sessionId:'public-session'});
const empty=()=>({retire:[],disconnect:()=>[],finalize:()=>{}});
test('caller projection is frozen and detached without reading unrelated fields',()=>{
 let reads=0;const source=identity();Object.defineProperty(source,'unrelated',{get(){reads++;throw Error('must not read');}});
 const copy=I_MortalCallerIdentity(source);source.accountId='changed';assert.equal(copy.accountId,'public-account');assert(Object.isFrozen(copy));assert.deepEqual(Object.keys(copy),['accountId','agentId','ownerDeviceId','sessionId']);assert.equal(reads,0);
});
test('caller accessors and proxies are denied without executing their hooks',()=>{
 let reads=0;const source=identity();Object.defineProperty(source,'accountId',{get(){reads++;return 'active';}});
 assert.throws(()=>I_MortalCallerIdentity(source),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);
 assert.throws(()=>I_MortalCallerIdentity(new Proxy(identity(),{get(){reads++;throw Error('active');}})),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);assert.equal(reads,0);
});
test('caller fields must be bounded nonempty primitive public identifiers',()=>{
 for(const value of ['',null,1,{},'with space','with\nnewline','x'.repeat(257)])assert.throws(()=>I_MortalCallerIdentity({...identity(),sessionId:value}),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);
 assert.equal(I_MortalCallerIdentity({...identity(),sessionId:'x'.repeat(256)}).sessionId.length,256);
});
test('inherited identity and class instances cannot supply caller fields',()=>{
 assert.throws(()=>I_MortalCallerIdentity(Object.create(identity())),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);
 assert.throws(()=>I_MortalCallerIdentity(new class {constructor(){Object.assign(this,identity());}}),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);
 assert.equal(I_MortalCallerIdentity(Object.assign(Object.create(null),identity())).accountId,'public-account');
});
test('read observation does not reset the last completed stop result',async()=>{
 const guard=new I_MortalAccountLifecycle(),who=identity(),result=guard.stop(who,empty());await result;
 assert(guard.current(guard.observe(who)));assert.equal(guard.stop(who,null),result);
});
test('read observations invalidate on scoped stop and cannot bypass pending cleanup',async()=>{
 const guard=new I_MortalAccountLifecycle(),who=identity(),old=guard.observe(who),other=guard.observe({...who,agentId:'other'});let release;
 const ports=empty();ports.disconnect=()=>[()=>new Promise(resolve=>{release=resolve;})];const result=guard.stop(who,ports);
 assert.equal(guard.current(old),false);assert.equal(guard.current(other),true);assert.throws(()=>guard.observe(who),/TRADING_STOPPED/);
 release();await result;assert.equal(guard.current(old),false);
});
