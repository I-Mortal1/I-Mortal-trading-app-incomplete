import {test,mock} from 'node:test';
import assert from 'node:assert/strict';
import {makePublicFixture,wire,hash} from '../../artifacts/I_Mortal-authentication-real-public-fixture-20261107/public-fixture.mjs';
import {AuthenticationRequestReplayCoordinator as Replay} from './I_Mortal-authentication-request-replay.mjs';
import {AuthenticationCurrentFence as Fence} from './I_Mortal-authentication-current-fence.mjs';
// Protocol/race fixtures ONLY: fresh multi-message responses stub verification.
// Existing separate real-public tests retain actual WebCrypto verification.
const denied=value=>assert.rejects(value,{message:'AUTHENTICATION_CURRENT_FENCE_DENIED'});
async function fixture(platform='windows',change=()=>{}){
 const f=await makePublicFixture(platform),rows=new Map(),journalRows=new Map(),queries=[];
 const sql={async reserve(id,digest,expiresAt,bytes){if(rows.has(id))return false;rows.set(id,{state:'pending',bytes:bytes.slice(),expiresAt});return true;},
  async consume(id){const r=rows.get(id);if(r?.state!=='pending')return null;r.state='consumed';return {bytes:r.bytes.slice(),expiresAt:r.expiresAt};}};
 const journal={async check(){},async begin(id,digest,expiresAt){if(journalRows.has(id))throw Error();journalRows.set(id,{state:'reserved',digest,expiresAt});},
  async publish(id,digest){const r=journalRows.get(id);if(r?.state!=='reserved'||r.digest!==digest)throw Error();r.state='published';},
  async consume(id,digest,expiresAt){const r=journalRows.get(id);if(r?.state!=='published'||r.digest!==digest||r.expiresAt!==expiresAt)throw Error();r.state='consumed';},
  async abandon(id){const r=journalRows.get(id);if(r?.state!=='consumed')journalRows.set(id,{...r,state:'abandoned'});}};
 const reader={async readCurrent(queryWire){
  const query=JSON.parse(new TextDecoder().decode(queryWire));queries.push(query);
  const snapshot={...f.snapshot};await change(queries.length,snapshot);
  const envelope={...f.envelope,request_digest:await hash(queryWire),snapshot_digest:await hash(wire(snapshot))};
  return wire({envelope:Buffer.from(wire(envelope)).toString('base64url'),snapshot:Buffer.from(wire(snapshot)).toString('base64url')});
 }};
 const replay=new Replay(sql,journal),pending=await replay.reserve(f.args[3],Math.floor(Date.now()/1000)+30);
 const flow=new Fence(replay,reader,f.registryPin,f.trustPin);
 return {...f,flow,replay,pending,reader,queries,journalRows,sql,args:[pending.id,pending.digest,...f.args.slice(0,3)]};
}
test('protocol success checks new nonces before and after and exposes no grant',async()=>{
 const f=await fixture(),stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{const result=await f.flow.complete(...f.args);assert.equal(result.kind,'fresh-snapshot-fenced-review-not-enrollment-authority');
  assert(Object.isFrozen(result));assert.equal(f.queries.length,2);assert.notEqual(f.queries[0].nonce,f.request.nonce);assert.notEqual(f.queries[0].nonce,f.queries[1].nonce);
  assert(!('request' in result));assert(!('nonce' in result));assert(!('canSign' in result));assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
 }finally{stub.mock.restore();}
});
test('revocation arriving after original verification denies and burns attempt',async()=>{
 const f=await fixture('windows',(step,snapshot)=>{if(step===2)snapshot.status='revoked';}),stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{await denied(f.flow.complete(...f.args));assert.equal(f.queries.length,2);assert.equal(f.journalRows.get(f.pending.id).state,'consumed');await denied(f.flow.complete(...f.args));}
 finally{stub.mock.restore();}
});
test('changed revision or authority epoch during the flow denies',async()=>{
 const stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{for(const key of ['registry_revision','authority_epoch']){const f=await fixture('windows',(step,snapshot)=>{if(step===2)snapshot[key]='2';});await denied(f.flow.complete(...f.args));}}
 finally{stub.mock.restore();}
});
test('an old signed receipt cannot answer a fresh query',async()=>{
 const f=await fixture();f.reader.readCurrent=async()=>wire({envelope:Buffer.from(f.args[4]).toString('base64url'),snapshot:Buffer.from(f.args[3]).toString('base64url')});
 const stub=mock.method(crypto.subtle,'verify',async()=>assert.fail('stale response reached verification'));
 try{await denied(f.flow.complete(...f.args));}finally{stub.mock.restore();}
});
test('original signature failure prevents the after query',async()=>{
 const f=await fixture();let calls=0;const stub=mock.method(crypto.subtle,'verify',async()=>++calls<=2);
 try{await denied(f.flow.complete(...f.args));assert.equal(f.queries.length,1);assert.equal(calls,3);}
 finally{stub.mock.restore();}
});
test('transport failures before or after verification never return a result',async()=>{
 const stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{for(const failedStep of [1,2]){const f=await fixture('windows',step=>{if(step===failedStep)throw Error('synthetic transport outage');});await denied(f.flow.complete(...f.args));assert.equal(f.journalRows.get(f.pending.id).state,'consumed');}}
 finally{stub.mock.restore();}
});
test('booleans, extra authority flags and oversized responses cannot authorize',async()=>{
 for(const response of [true,new Uint8Array(12289),wire({verified:true}),new Uint8Array([255])]){
  const f=await fixture();f.reader.readCurrent=async()=>response;await denied(f.flow.complete(...f.args));assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
 }
});
test('all five platform variants share the same freshness fence',async()=>{
 const stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{for(const platform of ['windows','linux','android','ios','macos']){const f=await fixture(platform);assert.equal((await f.flow.complete(...f.args)).review.snapshot.platform,platform);assert.equal(f.queries.length,2);}}
 finally{stub.mock.restore();}
});
test('malformed original response burns state without contacting provider',async()=>{
 const f=await fixture();f.args[4]=new Uint8Array(4097);await denied(f.flow.complete(...f.args));assert.equal(f.queries.length,0);assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
});
test('missing currentness transport has no permissive fallback',async()=>{
 const f=await fixture();assert.throws(()=>new Fence(f.replay,null,f.registryPin,f.trustPin),{message:'AUTHENTICATION_CURRENT_FENCE_DENIED'});
});
test('zero and repeated fresh nonces fail without a fallback',async()=>{
 const stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{for(const byte of [0,6]){const f=await fixture(),rng=mock.method(crypto,'getRandomValues',buffer=>buffer.fill(byte));
  try{await denied(f.flow.complete(...f.args));assert.equal(f.journalRows.get(f.pending.id).state,'consumed');}finally{rng.mock.restore();}
 }}finally{stub.mock.restore();}
});
test('a receipt for a different trust epoch request is rejected',async()=>{
 const f=await fixture(),read=f.reader.readCurrent.bind(f.reader);
 f.reader.readCurrent=async query=>{
  const response=JSON.parse(new TextDecoder().decode(await read(query)));
  const envelope=JSON.parse(Buffer.from(response.envelope,'base64url').toString('utf8'));
  envelope.request_digest=await hash(wire({...JSON.parse(new TextDecoder().decode(query)),trust_epoch:'2'}));
  return wire({...response,envelope:Buffer.from(wire(envelope)).toString('base64url')});
 };
 const stub=mock.method(crypto.subtle,'verify',async()=>assert.fail('wrong trust epoch reached verification'));
 try{await denied(f.flow.complete(...f.args));}finally{stub.mock.restore();}
});
test('stalled reader times out, aborts its signal and cannot resume from a late reply',async t=>{
 const f=await fixture(),normal=f.reader.readCurrent.bind(f.reader);let release,query,signal,entered;
 const ready=new Promise(resolve=>{entered=resolve;});
 f.reader.readCurrent=(bytes,operationSignal)=>{query=bytes;signal=operationSignal;entered();return new Promise(resolve=>{release=resolve;});};
 t.mock.timers.enable({apis:['setTimeout']});
 const stub=mock.method(crypto.subtle,'verify',async()=>assert.fail('late response resumed verification'));
 try{
  const rejected=denied(f.flow.complete(...f.args));await ready;t.mock.timers.tick(5000);await rejected;
  assert.equal(signal.aborted,true);release(await normal(query));await new Promise(setImmediate);
  assert.equal(stub.mock.callCount(),0);assert.equal(f.queries.length,1);assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
 }finally{stub.mock.restore();t.mock.timers.reset();}
});
test('caller cancellation aborts the provider wait and exposes no result',async()=>{
 const f=await fixture(),controller=new AbortController();let signal,entered;const ready=new Promise(resolve=>{entered=resolve;});
 f.reader.readCurrent=(_bytes,operationSignal)=>{signal=operationSignal;entered();return new Promise(()=>{});};
 const rejected=denied(f.flow.complete(...f.args,controller.signal));await ready;controller.abort();await rejected;
 assert.equal(signal.aborted,true);assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
});
test('a stalled after-query cannot return an already signature-checked result',async t=>{
 const f=await fixture(),normal=f.reader.readCurrent.bind(f.reader);let calls=0,entered,signal;
 const ready=new Promise(resolve=>{entered=resolve;});
 f.reader.readCurrent=(bytes,operationSignal)=>{if(++calls===1)return normal(bytes);signal=operationSignal;entered();return new Promise(()=>{});};
 t.mock.timers.enable({apis:['setTimeout']});const stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{const rejected=denied(f.flow.complete(...f.args));await ready;t.mock.timers.tick(5000);await rejected;assert(signal.aborted);assert.equal(calls,2);}
 finally{stub.mock.restore();t.mock.timers.reset();}
});
test('cancelling one stalled operation leaves another operation usable',async()=>{
 const stalled=await fixture(),normal=await fixture(),controller=new AbortController();let entered;
 const ready=new Promise(resolve=>{entered=resolve;});stalled.reader.readCurrent=()=>{entered();return new Promise(()=>{});};
 const rejection=denied(stalled.flow.complete(...stalled.args,controller.signal));await ready;
 const stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{assert.equal((await normal.flow.complete(...normal.args)).kind,'fresh-snapshot-fenced-review-not-enrollment-authority');}
 finally{stub.mock.restore();controller.abort();await rejection;}
});
test('pre-aborted caller preserves an unconsumed request on every platform',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
  const f=await fixture(platform),controller=new AbortController();controller.abort();
  let consumed=0;const consume=f.sql.consume.bind(f.sql);
  f.sql.consume=async id=>{consumed++;return consume(id);};
  await denied(f.flow.complete(...f.args,controller.signal));await new Promise(setImmediate);
  assert.equal(f.queries.length,0,platform);assert.equal(consumed,0,platform);
  assert.equal(f.journalRows.get(f.pending.id).state,'published',platform);
  const stub=mock.method(crypto.subtle,'verify',async()=>true);
  try{const result=await f.flow.complete(...f.args);assert.equal(result.kind,'fresh-snapshot-fenced-review-not-enrollment-authority');}
  finally{stub.mock.restore();}
  assert.equal(consumed,1,platform);assert.equal(f.queries.length,2,platform);
 }
});
test('a late replay-store result cannot start verification after deadline',async t=>{
 const f=await fixture(),normal=f.sql.consume.bind(f.sql);let release,entered,id;
 const ready=new Promise(resolve=>{entered=resolve;});
 f.sql.consume=value=>{id=value;entered();return new Promise(resolve=>{release=resolve;});};
 t.mock.timers.enable({apis:['setTimeout']});
 try{const rejected=denied(f.flow.complete(...f.args));await ready;t.mock.timers.tick(5000);await rejected;
  release(await normal(id));await new Promise(setImmediate);assert.equal(f.queries.length,0);
 }finally{t.mock.timers.reset();}
});

async function additionalAttempt(f,nonce='7'.repeat(64),change={}){
 const bytes=wire({...f.request,...change,nonce}),pending=await f.replay.reserve(bytes,Math.floor(Date.now()/1000)+30);
 const envelope=wire({...f.envelope,request_digest:await hash(bytes)});
 return {pending,args:[pending.id,pending.digest,wire(f.candidate),wire(f.snapshot),envelope]};
}

test('capacity rejects before consuming another request and cancellation frees its own slot',async()=>{
 const f=await fixture(),next=await additionalAttempt(f),flow=new Fence(f.replay,f.reader,f.registryPin,f.trustPin,1);
 const normal=f.reader.readCurrent.bind(f.reader),controller=new AbortController();let entered;
 const ready=new Promise(resolve=>{entered=resolve;});
 f.reader.readCurrent=()=>{entered();return new Promise(()=>{});};
 const first=denied(flow.complete(...f.args,controller.signal));await ready;
 await denied(flow.complete(...next.args));await denied(flow.complete(...next.args));
 assert.equal(f.journalRows.get(next.pending.id).state,'published');
 f.reader.readCurrent=normal;controller.abort();await first;
 const stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{assert.equal((await flow.complete(...next.args)).kind,'fresh-snapshot-fenced-review-not-enrollment-authority');}
 finally{stub.mock.restore();}
});

test('deadline rejection frees the slot without accepting a stalled provider result',async t=>{
 const f=await fixture(),next=await additionalAttempt(f),flow=new Fence(f.replay,f.reader,f.registryPin,f.trustPin,1);
 const normal=f.reader.readCurrent.bind(f.reader);let entered;
 const ready=new Promise(resolve=>{entered=resolve;});
 f.reader.readCurrent=()=>{entered();return new Promise(()=>{});};
 t.mock.timers.enable({apis:['setTimeout']});
 try{
  const first=denied(flow.complete(...f.args));await ready;t.mock.timers.tick(5000);await first;
  f.reader.readCurrent=normal;const stub=mock.method(crypto.subtle,'verify',async()=>true);
  try{assert.equal((await flow.complete(...next.args)).kind,'fresh-snapshot-fenced-review-not-enrollment-authority');}
  finally{stub.mock.restore();}
 }finally{t.mock.timers.reset();}
});

test('capacity configuration has exact bounded integer syntax',async()=>{
 const f=await fixture();
 for(const value of [0,-1,33,1.5,true,'8',NaN,Infinity])
  assert.throws(()=>new Fence(f.replay,f.reader,f.registryPin,f.trustPin,value),{message:'AUTHENTICATION_CURRENT_FENCE_DENIED'});
 for(const value of [1,8,32])assert(new Fence(f.replay,f.reader,f.registryPin,f.trustPin,value));
});

test('a coherent substituted candidate/snapshot burns the attempt before external query',async()=>{
 for(const platform of ['windows','linux','android','ios','macos']){
 const f=await fixture(platform),scope=f.candidate.scope.replace('/account_1/','/other/');
 f.args[2]=wire({...f.candidate,account:'other',scope});
 f.args[3]=wire({...f.snapshot,account:'other',scope});
 await denied(f.flow.complete(...f.args));
 assert.equal(f.queries.length,0);assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
 await denied(f.flow.complete(...f.args));assert.equal(f.queries.length,0);
 }
});

test('consumed request epoch/platform/revision/digest mismatch cannot trigger a provider query',async()=>{
 for(const platform of ['windows','linux','android','ios','macos'])
 for(const change of [{authority_epoch:'2'},{platform:platform==='android'?'ios':'android'},{minimum_revision:'2'},{candidate_digest:'0'.repeat(64)}]){
  const f=await fixture(platform),attempt=await additionalAttempt(f,'7'.repeat(64),change);
  await denied(f.flow.complete(...attempt.args));
  assert.equal(f.queries.length,0);assert.equal(f.journalRows.get(attempt.pending.id).state,'consumed');
  assert.equal(f.journalRows.get(f.pending.id).state,'published');
 }
});
