// I_Mortal software-only local fencing; no credentials, keys or providers.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {I_MortalAccountLifecycle} from '../src/account-lifecycle.mjs';
const owner={accountId:'public-account',agentId:'public-agent'};
const empty=()=>({retire:[],disconnect:()=>[],finalize:()=>{}});
const uncertain=error=>error.message==='TEE_PROTECTED_EXECUTION_UNCERTAIN';
test('stop invalidates all earlier tickets and does not revive them after cleanup',async()=>{
 const guard=new I_MortalAccountLifecycle(),a=guard.begin(owner),b=guard.begin(owner);
 const stopped=guard.stop(owner,empty());assert.equal(guard.current(a),false);assert.equal(guard.current(b),false);
 await stopped;assert.equal(guard.current(a),false);assert.equal(guard.current(guard.begin(owner)),true);
});
test('account and agent scopes remain separate including delimiter-bearing identities',async()=>{
 const guard=new I_MortalAccountLifecycle(),a=guard.begin(owner),b=guard.begin({...owner,accountId:'other'}),c=guard.begin({...owner,agentId:'other'});
 const x=guard.begin({accountId:'a,b',agentId:'c'}),y=guard.begin({accountId:'a',agentId:'b,c'});
 await guard.stop(owner,empty());assert.equal(guard.current(a),false);for(const ticket of [b,c,x,y])assert.equal(guard.current(ticket),true);
 await guard.stop({accountId:'a,b',agentId:'c'},empty());assert.equal(guard.current(x),false);assert.equal(guard.current(y),true);
});
test('reentrant and repeated stops share one result without inspecting new ports',async()=>{
 const guard=new I_MortalAccountLifecycle();let inside,calls=0;
 const ports=empty();ports.retire=[()=>{calls++;inside=guard.stop(owner,null);}];
 const result=guard.stop(owner,ports);assert.equal(inside,result);await result;assert.equal(guard.stop(owner,null),result);assert.equal(calls,1);
});
test('cleanup failure still runs every retirement and disconnect once',async()=>{
 const guard=new I_MortalAccountLifecycle(),events=[],ticket=guard.begin(owner);let reads=0;
 const reason={get message(){reads++;throw Error('must not read');}};
 await assert.rejects(guard.stop(owner,{retire:[()=>{events.push('remove-all');},()=>{events.push('revoke-a');throw reason;},()=>{events.push('revoke-b');}],disconnect:()=>[async()=>{events.push('close-a');throw reason;},async()=>{events.push('close-b');}],finalize:()=>{events.push('final');}}),uncertain);
 assert.deepEqual(events,['remove-all','revoke-a','revoke-b','close-a','close-b','final']);assert.equal(reads,0);assert.equal(guard.current(ticket),false);
});
test('pending stop blocks new admission until cleanup settles',async()=>{
 const guard=new I_MortalAccountLifecycle();let release;const pending=new Promise(resolve=>{release=resolve;});
 const ports=empty();ports.disconnect=()=>[()=>pending];const result=guard.stop(owner,ports);
 assert.throws(()=>guard.begin(owner),/TRADING_STOPPED/);release();await result;assert.equal(guard.current(guard.begin(owner)),true);
});
test('timeout keeps old tickets invalid and late cleanup does not restore them',async context=>{
 context.mock.timers.enable({apis:['setTimeout']});const guard=new I_MortalAccountLifecycle(),ticket=guard.begin(owner);let release;
 const ports=empty();ports.disconnect=()=>[()=>new Promise(resolve=>{release=resolve;})];
 const result=guard.stop(owner,ports),denial=assert.rejects(result,uncertain);context.mock.timers.tick(5000);await denial;
 assert.throws(()=>guard.begin(owner),/TRADING_STOPPED/);release();await Promise.resolve();assert.equal(guard.current(ticket),false);assert.throws(()=>guard.begin(owner),/TRADING_STOPPED/);assert.throws(()=>guard.observe(owner),/TRADING_STOPPED/);
});
test('forged tickets and caller accessors cannot acquire local scope',()=>{
 const guard=new I_MortalAccountLifecycle();let reads=0;assert.equal(guard.current({}),false);
 assert.throws(()=>guard.begin({get accountId(){reads++;return 'active';},agentId:'public'}),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);
 assert.throws(()=>guard.begin(new Proxy(owner,{get(){reads++;throw Error('active');}})),/AUTHENTICATED_NATIVE_SESSION_REQUIRED/);assert.equal(reads,0);
});
test('source wires scoped stop and late-connect guard without serial disconnect awaits',async()=>{
 const source=await readFile(new URL('../src/service.mjs',import.meta.url),'utf8');
 const connect=source.split('async connect(session,grant,priorTicket)')[1].split('async reconnect')[0];
 assert(connect.indexOf('ticket=this.#accountLifecycle.begin(caller)')<connect.indexOf('await this.#runtime.connect'));
 assert(connect.indexOf('!this.#accountLifecycle.current(ticket)')<connect.indexOf('this.#connections.set('));
 const stop=source.split('async stop(session){')[1].split('close(){')[0];
 assert(stop.includes('await this.#accountLifecycle.stop(caller,{'));assert(stop.includes('for(const [id] of entries)this.#connections.delete(id)'));
 assert(stop.includes('...entries.map(([,entry])=>()=>this.#authority.revoke(entry.grant.id))'));
 assert(stop.includes('disconnect:()=>entries.map(([id,entry])=>()=>this.#runtime.disconnect(id,entry.caller))'));
 assert(!stop.includes('await this.#runtime.disconnect'));
});

test('uncertain cleanup fences only the affected account and agent',async()=>{
 const guard=new I_MortalAccountLifecycle(),other={...owner,accountId:'other-public-account'},ticket=guard.begin(other);
 await assert.rejects(guard.stop(owner,{...empty(),retire:[()=>{throw Error('PUBLIC_REVOKE_FAILURE');}]}),uncertain);
 assert.throws(()=>guard.begin(owner),/TRADING_STOPPED/);assert.throws(()=>guard.observe(owner),/TRADING_STOPPED/);
 assert.equal(guard.current(ticket),true);assert.equal(guard.current(guard.begin(other)),true);
});
test('repeated uncertain stop preserves rejection without invoking new ports',async()=>{
 const guard=new I_MortalAccountLifecycle();let calls=0;const result=guard.stop(owner,{...empty(),retire:[()=>{calls++;throw Error();}]});
 await assert.rejects(result,uncertain);assert.equal(guard.stop(owner,null),result);await assert.rejects(result,uncertain);assert.equal(calls,1);assert.throws(()=>guard.begin(owner),/TRADING_STOPPED/);
});
test('unexpected asynchronous retirement cannot reopen scope',async()=>{
 const guard=new I_MortalAccountLifecycle();await assert.rejects(guard.stop(owner,{...empty(),retire:[()=>Promise.resolve()]}),uncertain);
 await Promise.resolve();assert.throws(()=>guard.begin(owner),/TRADING_STOPPED/);assert.throws(()=>guard.observe(owner),/TRADING_STOPPED/);
});
