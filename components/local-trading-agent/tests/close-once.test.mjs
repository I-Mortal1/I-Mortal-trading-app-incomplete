import test from 'node:test';

import assert from 'node:assert/strict';

import {AsyncLocalStorage} from 'node:async_hooks';

import {readFile} from 'node:fs/promises';

import {I_MortalCloseOnce} from '../src/close-once.mjs';

const uncertain=error=>error.message==='TEE_PROTECTED_EXECUTION_UNCERTAIN'&&!Object.hasOwn(error,'cause');

const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};

const tick=()=>new Promise(resolve=>setImmediate(resolve));

test('retirement is synchronous and reentrant/concurrent closes share one result',async()=>{

 const close=new I_MortalCloseOnce(),gate=deferred(),events=[];let reentrant;

 const result=close.run({retire:[()=>{events.push('retire');reentrant=close.run(null);}],disconnect:()=>[()=>{events.push('one');return gate.promise;},async()=>{events.push('two');}],finalize:()=>{events.push('final');}});

 assert.equal(reentrant,result);assert.equal(close.run(null),result);assert.deepEqual(events,['retire','one','two']);

 gate.resolve();await result;assert.deepEqual(events,['retire','one','two','final']);assert.equal(close.run(null),result);

});

test('disconnect failures do not skip others or inspect private diagnostics',async()=>{

 let reads=0,second=0,final=0;const reason={get message(){reads++;throw Error('active');},toString(){reads++;return 'SYNTHETIC_PRIVATE_DIAGNOSTIC';}};

 const result=new I_MortalCloseOnce().run({retire:[],disconnect:()=>[()=>Promise.reject(reason),async()=>{second++;}],finalize:()=>{final++;}});

 await assert.rejects(result,uncertain);assert.equal(second,1);assert.equal(final,1);assert.equal(reads,0);

});

test('one retirement failure still retires the other managers and runs cleanup',async()=>{

 const events=[];

 await assert.rejects(new I_MortalCloseOnce().run({retire:[()=>{throw Error('SYNTHETIC_PRIVATE_DIAGNOSTIC');},()=>{events.push('other-retired');}],disconnect:()=>[async()=>{events.push('disconnect');}],finalize:()=>{events.push('final');}}),uncertain);

 assert.deepEqual(events,['other-retired','disconnect','final']);

});

test('finalizer failure is fixed and finalization is never repeated',async()=>{

 const close=new I_MortalCloseOnce();let calls=0;

 const result=close.run({retire:[],disconnect:()=>[],finalize:()=>{calls++;throw Error('SYNTHETIC_PRIVATE_DIAGNOSTIC');}});

 await assert.rejects(result,uncertain);assert.equal(close.run(null),result);assert.equal(calls,1);

});

test('a hung disconnect times out once and late settlement cannot refinalize',async context=>{

 context.mock.timers.enable({apis:['setTimeout']});const close=new I_MortalCloseOnce(),gate=deferred();let second=0,final=0;

 const result=close.run({retire:[],disconnect:()=>[()=>gate.promise,async()=>{second++;}],finalize:()=>{final++;}}),denial=assert.rejects(result,uncertain);

 context.mock.timers.tick(5000);await denial;assert.equal(second,1);assert.equal(final,1);

 gate.reject({get message(){throw Error('must not read');}});await tick();assert.equal(final,1);assert.equal(close.run(null),result);

});

test('ordinary async-local promises remain usable without exporting context',async()=>{

 const local=new AsyncLocalStorage();let finalized=0;

 await local.run(Object.freeze({requestId:'public-fixture'}),()=>new I_MortalCloseOnce().run({retire:[],disconnect:()=>[async()=>{assert.equal(local.getStore().requestId,'public-fixture');}],finalize:()=>{finalized++;}}));

 assert.equal(finalized,1);

});

test('foreign thenable accessors and mutable Promise properties are never read',async()=>{

 let reads=0;const thenable={get then(){reads++;throw Error('active');}},promise=new Promise(()=>{});

 Object.defineProperty(promise,'constructor',{get(){reads++;throw Error('active');}});

 for(const value of [thenable,promise])await assert.rejects(new I_MortalCloseOnce().run({retire:[],disconnect:()=>[()=>value],finalize:()=>{}}),uncertain);

 assert.equal(reads,0);

});

test('invalid port accessors are denied and a settled latch never reads later inputs',async()=>{

 let reads=0;const ports={disconnect:()=>[],finalize:()=>{}};Object.defineProperty(ports,'retire',{enumerable:true,get(){reads++;throw Error('active');}});

 const close=new I_MortalCloseOnce(),result=close.run(ports);await assert.rejects(result,uncertain);

 assert.equal(close.run(new Proxy({},{get(){reads++;throw Error('active');}})),result);assert.equal(reads,0);

});

test('service source delegates close and guards late connection publication',async()=>{

 const source=await readFile(new URL('../src/service.mjs',import.meta.url),'utf8');

 assert(source.includes('#closing=new I_MortalCloseOnce()'));assert(source.includes('return this.#closing.run({'));

 assert(source.includes('retire:[()=>{this.#stopped=true;},()=>this.#enrollment.retire(),()=>this.#agentSessions.retire()]'));

 const connect=source.split('async connect(session,grant,priorTicket)')[1].split('async reconnect')[0];

 assert(connect.indexOf('if(!saved||this.#stopped||!this.#accountLifecycle.current(ticket)){try{await new I_MortalCloseOnce()')<connect.indexOf('this.#connections.set('));

 assert(connect.includes("throw Error('TEE_PROTECTED_EXECUTION_UNCERTAIN')"));

});

test('planning failure happens after retirement and still finalizes once',async()=>{

 const events=[];

 await assert.rejects(new I_MortalCloseOnce().run({retire:[()=>{events.push('retire');}],disconnect:()=>{assert.deepEqual(events,['retire']);throw Error('SYNTHETIC_PRIVATE_DIAGNOSTIC');},finalize:()=>{events.push('final');}}),uncertain);

 assert.deepEqual(events,['retire','final']);

});

test('cleanup does not silently omit entries beyond the normal connection limit',async()=>{

 let calls=0,final=0;

 await new I_MortalCloseOnce().run({retire:[],disconnect:()=>Array.from({length:101},()=>async()=>{calls++;}),finalize:()=>{final++;}});

 assert.equal(calls,101);assert.equal(final,1);

});

