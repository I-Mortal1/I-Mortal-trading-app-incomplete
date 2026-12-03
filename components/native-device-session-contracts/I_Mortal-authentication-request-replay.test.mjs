import {test,mock} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {AuthenticationRequestReplayCoordinator as Coordinator,describeAuthenticationRequest as describe} from './I_Mortal-authentication-request-replay.mjs';

// Key-free SOFTWARE fixture: in-memory SQLite plus a separate in-memory journal.
// No independent durability, PostgreSQL, accepted host or native runtime is claimed.
const request=(change={})=>new TextEncoder().encode(JSON.stringify(Object.fromEntries(Object.entries({
 audience:'imortal-authentication-registry',authority_epoch:'1',candidate_digest:'1'.repeat(64),minimum_revision:'1',
 nonce:'6'.repeat(64),platform:'windows',protocol:'imortal-authentication-registry-request-v2',trust_epoch:'1',...change}).sort(([a],[b])=>a<b?-1:a>b?1:0))));
const denied=promise=>assert.rejects(promise,{message:'AUTHENTICATION_REQUEST_REPLAY_DENIED_OR_UNCERTAIN'});
test('proxy byte inputs are rejected without prototype traps',async()=>{
 let calls=0;const proxy=new Proxy(request(),{getPrototypeOf(){calls++;throw Error('PUBLIC_TRAP');}});
 await denied(describe(proxy));assert.equal(calls,0);
});
test('intrinsic byte snapshots ignore prototype and shadowed accessors',async()=>{
 const bytes=request(),expected=await describe(bytes);let calls=0;
 const proto=new Proxy(Uint8Array.prototype,{getPrototypeOf(){calls++;throw Error('PUBLIC_TRAP');}});
 Object.setPrototypeOf(bytes,proto);
 for(const key of ['buffer','byteLength'])Object.defineProperty(bytes,key,{get(){calls++;throw Error('PUBLIC_TRAP');}});
 const actual=await describe(bytes);assert.equal(actual.digest,expected.digest);assert.equal(calls,0);
});
test('shared backing stores are denied while normal public byte views work',async()=>{
 const bytes=request(),shared=new Uint8Array(new SharedArrayBuffer(bytes.length));shared.set(bytes);
 await denied(describe(shared));await denied(describe(new Int8Array(bytes)));
 assert.equal((await describe(Buffer.from(bytes))).digest,(await describe(bytes)).digest);
});
function fixture(){
 const db=new DatabaseSync(':memory:');
 db.exec("CREATE TABLE requests(id TEXT PRIMARY KEY,digest TEXT NOT NULL,expiresAt INTEGER NOT NULL,bytes BLOB NOT NULL,state TEXT NOT NULL) STRICT");
 const states=new Map();let failPublish=false,failSqlAfterInsert=false;
 const journal={
  async check(){},
  async begin(id,digest,expiresAt){if(states.has(id))throw Error('duplicate');states.set(id,{state:'reserved',digest,expiresAt});},
  async publish(id,digest){if(failPublish)throw Error('uncertain');const r=states.get(id);if(r?.state!=='reserved'||r.digest!==digest)throw Error('invalid');r.state='published';},
  async consume(id,digest,expiresAt){const r=states.get(id);if(r?.state!=='published'||r.digest!==digest||r.expiresAt!==expiresAt)throw Error('replay');r.state='consumed';},
  async abandon(id){const r=states.get(id);if(r?.state==='consumed')return;states.set(id,{...r,state:'abandoned'});}
 };
 const sql={
  async reserve(id,digest,expiresAt,bytes){const result=db.prepare("INSERT INTO requests VALUES(?,?,?,?,'pending') ON CONFLICT DO NOTHING").run(id,digest,expiresAt,bytes);if(failSqlAfterInsert)throw Error('uncertain');return result.changes===1;},
  async consume(id){return db.prepare("UPDATE requests SET state='consumed' WHERE id=? AND state='pending' RETURNING bytes,expiresAt").get(id)??null;}
 };
 return {coordinator:new Coordinator(sql,journal),db,states,journal,sql,
  expiry:()=>Math.floor(Date.now()/1000)+30,
  failPublish:()=>{failPublish=true;},failSqlAfterInsert:()=>{failSqlAfterInsert=true;},close:()=>db.close()};
}
test('reserve/consume returns exact public bytes and retains terminal SQL/journal state',async()=>{
 const f=fixture();try{const bytes=request(),expected=bytes.slice();const pending=await f.coordinator.reserve(bytes,f.expiry());bytes.fill(0);
  assert.equal(pending.kind,'pending-public-authentication-request-not-authority');assert(Object.isFrozen(pending));
  assert.deepEqual(await f.coordinator.consume(pending.id,pending.digest),expected);
  assert.equal(f.states.get(pending.id).state,'consumed');assert.equal(f.db.prepare('SELECT state FROM requests').get().state,'consumed');
 }finally{f.close();}
});
test('all five platform request variants use the same replay contract',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
  const f=fixture();try{const bytes=request({platform}),p=await f.coordinator.reserve(bytes,f.expiry());assert.deepEqual(await f.coordinator.consume(p.id,p.digest),bytes);}finally{f.close();}
 }
});
test('second consumption and database restoration cannot replay a used nonce',async()=>{
 const f=fixture();try{const p=await f.coordinator.reserve(request(),f.expiry());await f.coordinator.consume(p.id,p.digest);
  await denied(f.coordinator.consume(p.id,p.digest));f.db.prepare("UPDATE requests SET state='pending'").run();
  await denied(f.coordinator.consume(p.id,p.digest));assert.equal(f.states.get(p.id).state,'consumed');
 }finally{f.close();}
});
test('reusing the nonce with another request is denied without adoption',async()=>{
 const f=fixture();try{const a=await describe(request()),b=await describe(request({authority_epoch:'2'}));assert.equal(a.id,b.id);assert.notEqual(a.digest,b.digest);
  await f.coordinator.reserve(request(),f.expiry());await denied(f.coordinator.reserve(request({authority_epoch:'2'}),f.expiry()));
  await denied(f.coordinator.consume(a.id,b.digest));
 }finally{f.close();}
});
test('wrong expected digest burns the attempt',async()=>{
 const f=fixture();try{const p=await f.coordinator.reserve(request(),f.expiry());await denied(f.coordinator.consume(p.id,'0'.repeat(64)));
  await denied(f.coordinator.consume(p.id,p.digest));assert.equal(f.states.get(p.id).state,'consumed');
 }finally{f.close();}
});
test('concurrent duplicate consumers produce exactly one valid result',async()=>{
 const f=fixture();try{const p=await f.coordinator.reserve(request(),f.expiry());const results=await Promise.allSettled(Array.from({length:8},()=>f.coordinator.consume(p.id,p.digest)));
  assert.equal(results.filter(r=>r.status==='fulfilled').length,1);await denied(f.coordinator.consume(p.id,p.digest));
 }finally{f.close();}
});
test('distinct requests remain usable concurrently',async()=>{
 const f=fixture();try{const pending=await Promise.all(Array.from({length:8},(_,i)=>f.coordinator.reserve(request({nonce:(i+1).toString(16).padStart(64,'0')}),f.expiry())));
  const results=await Promise.all(pending.map(p=>f.coordinator.consume(p.id,p.digest)));assert.equal(results.length,8);
 }finally{f.close();}
});
test('SQL insertion followed by uncertainty cannot be retried or consumed',async()=>{
 const f=fixture();try{const d=await describe(request());f.failSqlAfterInsert();await denied(f.coordinator.reserve(request(),f.expiry()));
  assert.equal(f.states.get(d.id).state,'abandoned');await denied(f.coordinator.consume(d.id,d.digest));
  await denied(f.coordinator.reserve(request(),f.expiry()));
 }finally{f.close();}
});
test('journal publication failure leaves no usable pending result',async()=>{
 const f=fixture();try{const d=await describe(request());f.failPublish();await denied(f.coordinator.reserve(request(),f.expiry()));
  await denied(f.coordinator.consume(d.id,d.digest));assert.equal(f.states.get(d.id).state,'abandoned');
 }finally{f.close();}
});
test('expiry tampering in SQL fails independent journal binding',async()=>{
 const f=fixture();try{const p=await f.coordinator.reserve(request(),f.expiry());f.db.prepare('UPDATE requests SET expiresAt=expiresAt+1').run();
  await denied(f.coordinator.consume(p.id,p.digest));
 }finally{f.close();}
});
test('expired consumption returns nothing and stays burned',async()=>{
 const f=fixture();let clock;try{const p=await f.coordinator.reserve(request(),f.expiry()),later=Date.now()+61000;clock=mock.method(Date,'now',()=>later);
  await denied(f.coordinator.consume(p.id,p.digest));assert.equal(f.states.get(p.id).state,'consumed');
 }finally{clock?.mock.restore();f.close();}
});
test('invalid data is rejected before trusted ports',async()=>{
 const bad=new Proxy({},{get(){assert.fail('trusted port reached');}}),c=new Coordinator(bad,bad);
 for(const bytes of [new Uint8Array(4097),request({platform:'browser'}),request({nonce:'0'.repeat(64)}),request({authority_epoch:'0'}),request({command:'forbidden'}),null])
  await denied(c.reserve(bytes,Math.floor(Date.now()/1000)+30));
});
test('expiry cannot be outside the short pending lifetime',async()=>{
 for(const offset of [-1,0,61]){const f=fixture();try{await denied(f.coordinator.reserve(request(),Math.floor(Date.now()/1000)+offset));assert.equal(f.db.prepare('SELECT count(*) AS n FROM requests').get().n,0);}finally{f.close();}}
});

test('SQL result accessors are denied without invoking their bodies',async()=>{
 for(const key of ['bytes','expiresAt']){
  const f=fixture();let touched=0;
  try{
   const pending=await f.coordinator.reserve(request(),f.expiry()),consume=f.sql.consume;
   f.sql.consume=async id=>{
    const row=await consume(id);
    Object.defineProperty(row,key,{enumerable:true,get(){touched++;throw Error('forbidden getter');}});
    return row;
   };
   await denied(f.coordinator.consume(pending.id,pending.digest));assert.equal(touched,0);
   await denied(f.coordinator.consume(pending.id,pending.digest));
  }finally{f.close();}
 }
});

test('SQL byte and expiry snapshots survive mutation during asynchronous hashing',async()=>{
 const f=fixture();let replacement;
 try{
  const expected=request(),pending=await f.coordinator.reserve(expected,f.expiry()),consume=f.sql.consume;
  let source;
  f.sql.consume=async id=>{source=await consume(id);return source;};
  const original=crypto.subtle.digest.bind(crypto.subtle);
  replacement=mock.method(crypto.subtle,'digest',async(...args)=>{
   const result=await original(...args);source.bytes.fill(0);source.expiresAt=0;return result;
  });
  assert.deepEqual(await f.coordinator.consume(pending.id,pending.digest),expected);
 }finally{replacement?.mock.restore();f.close();}
});

test('SQL result rejects symbol fields and inherited record prototypes',async()=>{
 for(const change of [row=>{row[Symbol('extra')]=true;return row;},row=>Object.assign(Object.create({inherited:true}),row)]){
  const f=fixture();try{
   const pending=await f.coordinator.reserve(request(),f.expiry()),consume=f.sql.consume;
   f.sql.consume=async id=>change(await consume(id));
   await denied(f.coordinator.consume(pending.id,pending.digest));
  }finally{f.close();}
 }
});

test('frozen SQL public records remain consumable',async()=>{
 const f=fixture();try{
  const expected=request(),pending=await f.coordinator.reserve(expected,f.expiry()),consume=f.sql.consume;
  f.sql.consume=async id=>Object.freeze(await consume(id));
  assert.deepEqual(await f.coordinator.consume(pending.id,pending.digest),expected);
 }finally{f.close();}
});

test('rejected duplicate reservation preserves the original pending request',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
 const f=fixture();try{
  const expected=request({platform}),pending=await f.coordinator.reserve(expected,f.expiry());
  await denied(f.coordinator.reserve(expected,f.expiry()));
  assert.equal(f.states.get(pending.id).state,'published');
  assert.deepEqual(await f.coordinator.consume(pending.id,pending.digest),expected);
 }finally{f.close();}
 }
});

test('invalid expiry cannot abandon a published reservation with the same nonce',async()=>{
 for(const platform of ['windows','linux','android','ios','macos'])for(const offset of [-1,0,61]){
  const f=fixture();try{
   const expected=request({platform}),pending=await f.coordinator.reserve(expected,f.expiry());
   await denied(f.coordinator.reserve(expected,Math.floor(Date.now()/1000)+offset));
   assert.equal(f.states.get(pending.id).state,'published');
   assert.deepEqual(await f.coordinator.consume(pending.id,pending.digest),expected);
  }finally{f.close();}
 }
});

test('uncertain begin remains fenced without SQL insertion or automatic adoption',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
 const f=fixture();try{
  const expected=request({platform}),original=f.journal.begin.bind(f.journal),record=await describe(expected);let first=true;
  f.journal.begin=async(...args)=>{await original(...args);if(first){first=false;throw Error('uncertain after begin');}};
  await denied(f.coordinator.reserve(expected,f.expiry()));
  assert.equal(f.states.get(record.id).state,'reserved');
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM requests').get().n,0);
  await denied(f.coordinator.reserve(expected,f.expiry()));
  assert.equal(f.states.get(record.id).state,'reserved');
  const fresh=request({platform,nonce:'7'.repeat(64)}),pending=await f.coordinator.reserve(fresh,f.expiry());
  assert.deepEqual(await f.coordinator.consume(pending.id,pending.digest),fresh);
  await denied(f.coordinator.consume(record.id,record.digest));
 }finally{f.close();}
 }
});

test('definitive losing consumer cannot abandon a winner waiting for journal commit',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
  const f=fixture();try{
   const expected=request({platform}),pending=await f.coordinator.reserve(expected,f.expiry());
   const normal=f.journal.consume.bind(f.journal);let release,entered;
   const ready=new Promise(resolve=>{entered=resolve;});
   f.journal.consume=async(...args)=>{entered();await new Promise(resolve=>{release=resolve;});return normal(...args);};
   const winner=f.coordinator.consume(pending.id,pending.digest);await ready;
   await denied(f.coordinator.consume(pending.id,pending.digest));
   assert.equal(f.states.get(pending.id).state,'published');
   release();assert.deepEqual(await winner,expected);
   assert.equal(f.states.get(pending.id).state,'consumed');
  }finally{f.close();}
 }
});

test('invalid expected digest does not consume or abandon a valid pending attempt',async()=>{
 const f=fixture();try{
  const expected=request(),pending=await f.coordinator.reserve(expected,f.expiry());
  for(const digest of ['invalid',null,true])await denied(f.coordinator.consume(pending.id,digest));
  assert.equal(f.states.get(pending.id).state,'published');
  assert.deepEqual(await f.coordinator.consume(pending.id,pending.digest),expected);
 }finally{f.close();}
});

test('SQL consume uncertainty still abandons and denies subsequent use',async()=>{
 for(const platform of ['windows','linux','android','ios','macos'])for(const outcome of ['throw','undefined']){
 const f=fixture();try{
  const pending=await f.coordinator.reserve(request({platform}),f.expiry()),normal=f.sql.consume.bind(f.sql);
  f.sql.consume=async id=>{await normal(id);if(outcome==='throw')throw Error('uncertain after SQL transition');return undefined;};
  await denied(f.coordinator.consume(pending.id,pending.digest));
  assert.equal(f.states.get(pending.id).state,'abandoned');
  f.sql.consume=normal;await denied(f.coordinator.consume(pending.id,pending.digest));
 }finally{f.close();}
 }
});

test('expiry during journal admission cannot reach SQL reservation',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
  const f=fixture();let clock;try{
   const expiry=f.expiry(),begin=f.journal.begin.bind(f.journal);let sqlCalls=0;
   f.journal.begin=async(...args)=>{await begin(...args);clock=mock.method(Date,'now',()=>expiry*1000);};
   const reserve=f.sql.reserve.bind(f.sql);f.sql.reserve=async(...args)=>{sqlCalls++;return reserve(...args);};
   await denied(f.coordinator.reserve(request({platform}),expiry));
   assert.equal(sqlCalls,0,platform);assert.equal(f.db.prepare('SELECT count(*) AS n FROM requests').get().n,0);
   assert.equal([...f.states.values()][0].state,'abandoned');
  }finally{clock?.mock.restore();f.close();}
 }
});

test('expiry during SQL reservation cannot publish a pending request',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
  const f=fixture();let clock;try{
   const expiry=f.expiry(),reserve=f.sql.reserve.bind(f.sql);let published=0;
   f.sql.reserve=async(...args)=>{const result=await reserve(...args);clock=mock.method(Date,'now',()=>expiry*1000);return result;};
   const publish=f.journal.publish.bind(f.journal);f.journal.publish=async(...args)=>{published++;return publish(...args);};
   await denied(f.coordinator.reserve(request({platform}),expiry));assert.equal(published,0,platform);
   assert.equal([...f.states.values()][0].state,'abandoned');
  }finally{clock?.mock.restore();f.close();}
 }
});

test('lost journal authority during begin denies before SQL reservation',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
  const f=fixture();try{
   let lost=false,calls=0;const begin=f.journal.begin.bind(f.journal),reserve=f.sql.reserve.bind(f.sql);
   f.journal.check=async()=>{if(lost)throw Error('PUBLIC_AUTHORITY_UNAVAILABLE');};
   f.journal.begin=async(...args)=>{await begin(...args);lost=true;};
   f.sql.reserve=async(...args)=>{calls++;return reserve(...args);};
   await denied(f.coordinator.reserve(request({platform}),f.expiry()));
   assert.equal(calls,0,platform);assert.equal([...f.states.values()][0].state,'abandoned');
  }finally{f.close();}
 }
});

test('lost journal authority during SQL reservation denies before publication',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
  const f=fixture();try{
   let lost=false,published=0;const reserve=f.sql.reserve.bind(f.sql),publish=f.journal.publish.bind(f.journal);
   f.journal.check=async()=>{if(lost)throw Error('PUBLIC_AUTHORITY_UNAVAILABLE');};
   f.sql.reserve=async(...args)=>{const result=await reserve(...args);lost=true;return result;};
   f.journal.publish=async(...args)=>{published++;return publish(...args);};
   const bytes=request({platform}),record=await describe(bytes);
   await denied(f.coordinator.reserve(bytes,f.expiry()));assert.equal(published,0,platform);
   assert.equal(f.states.get(record.id).state,'abandoned');
   lost=false;await denied(f.coordinator.consume(record.id,record.digest));
  }finally{f.close();}
 }
});

// A timeout stops caller waiting; it never proves an uncooperative provider stopped.
async function cleanupDenialWithinBound(action){
 let timer;
 try{await Promise.race([denied(action()),new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('PUBLIC_CLEANUP_BOUND_EXCEEDED')),3500);})]);}
 finally{clearTimeout(timer);}
}
test('stalled reserve cleanup returns fixed denial for all five platforms',async()=>{
 await Promise.all(['windows','linux','android','ios','macos'].map(async platform=>{
  const f=fixture();let abandons=0;
  try{
   f.journal.abandon=()=>{abandons++;return new Promise(()=>{});};f.failSqlAfterInsert();
   await cleanupDenialWithinBound(()=>f.coordinator.reserve(request({platform}),f.expiry()));
   assert.equal(abandons,1);assert.equal(f.db.prepare('SELECT state FROM requests').get().state,'pending');
   const record=await describe(request({platform}));assert.equal(f.states.get(record.id).state,'reserved');
  }finally{f.close();}
 }));
});
test('stalled uncertain-consume cleanup returns fixed denial for all five platforms',async()=>{
 await Promise.all(['windows','linux','android','ios','macos'].map(async platform=>{
  const f=fixture();let abandons=0;
  try{
   const pending=await f.coordinator.reserve(request({platform}),f.expiry()),consume=f.sql.consume;
   f.sql.consume=async id=>{await consume(id);throw Error('PUBLIC_SQL_UNCERTAIN');};
   f.journal.abandon=()=>{abandons++;return new Promise(()=>{});};
   await cleanupDenialWithinBound(()=>f.coordinator.consume(pending.id,pending.digest));
   assert.equal(abandons,1);assert.equal(f.db.prepare('SELECT state FROM requests').get().state,'consumed');
   assert.equal(f.states.get(pending.id).state,'published');
  }finally{f.close();}
 }));
});
