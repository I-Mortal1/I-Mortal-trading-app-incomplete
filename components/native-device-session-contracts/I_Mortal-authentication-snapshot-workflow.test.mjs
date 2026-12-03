import {test,mock} from 'node:test';
import assert from 'node:assert/strict';
import {AuthenticationRequestReplayCoordinator as Replay} from './I_Mortal-authentication-request-replay.mjs';
import {AuthenticationSnapshotWorkflow as Workflow} from './I_Mortal-authentication-snapshot-workflow.mjs';
// Public-only points; positive flow tests explicitly stub signature verification.
const h='3059301306072a8648ce3d020106082a8648ce3d03010703420004';
const point=(x,y)=>new Uint8Array(Buffer.from(h+x+y,'hex'));
const device=point('6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296','4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5');
const registry=point('7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978','07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1');
const trust=point('5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c','8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032');
const wire=v=>new TextEncoder().encode(JSON.stringify(Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0))));
const sha=async bytes=>Buffer.from(await crypto.subtle.digest('SHA-256',bytes)).toString('hex');
const denied=promise=>assert.rejects(promise,{message:'AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED'});
async function fixture(platform='windows'){
 const fp=await sha(device),candidate={account:'account_1',authentication_fingerprint:fp,authority_epoch:'1',device:'device_1',key_version:'auth_1',
  original_fingerprint:'1'.repeat(64),protocol:'imortal-authentication-enrollment-v2',public_spki:Buffer.from(device).toString('base64url'),role:'account_authentication',scope:'treasury/tenant_1/account_1/account_authentication/device_1/auth_1',tenant:'tenant_1'};
 const snapshot={account:'account_1',agent_fingerprint:'unassigned',authentication_fingerprint:fp,authority_epoch:'1',device:'device_1',key_version:'auth_1',manual_fingerprint:'unassigned',original_fingerprint:'1'.repeat(64),platform,protocol:'imortal-authentication-binding-snapshot-v2',registry_revision:'1',scope:candidate.scope,status:'active',tenant:'tenant_1',transaction_approval_fingerprint:'unassigned'};
 const request={audience:'imortal-authentication-registry',authority_epoch:'1',candidate_digest:await sha(wire(candidate)),minimum_revision:'1',nonce:'6'.repeat(64),platform,protocol:'imortal-authentication-registry-request-v2',trust_epoch:'1'};
 const now=Math.floor(Date.now()/1000),sig=('0'.repeat(63)+'1').repeat(2);
 const envelope={expires_at:String(now+10),issued_at:String(now),protocol:'imortal-authentication-registry-receipt-v2',registry_signature:sig,request_digest:await sha(wire(request)),snapshot_digest:await sha(wire(snapshot)),trust_signature:sig};
 const rows=new Map(),journalRows=new Map();
 const journal={async check(){},async begin(id,digest,expiresAt){if(journalRows.has(id))throw Error();journalRows.set(id,{state:'reserved',digest,expiresAt});},
  async publish(id,digest){const r=journalRows.get(id);if(r?.state!=='reserved'||r.digest!==digest)throw Error();r.state='published';},
  async consume(id,digest,expiresAt){const r=journalRows.get(id);if(r?.state!=='published'||r.digest!==digest||r.expiresAt!==expiresAt)throw Error();r.state='consumed';},
  async abandon(id){const r=journalRows.get(id);if(r?.state!=='consumed')journalRows.set(id,{...r,state:'abandoned'});}};
 const sql={async reserve(id,digest,expiresAt,bytes){if(rows.has(id))return false;rows.set(id,{state:'pending',digest,expiresAt,bytes:bytes.slice()});return true;},
  async consume(id){const r=rows.get(id);if(r?.state!=='pending')return null;r.state='consumed';return {bytes:r.bytes.slice(),expiresAt:r.expiresAt};}};
 const replay=new Replay(sql,journal),pending=await replay.reserve(wire(request),now+30);
 const registryCopy=registry.slice(),trustCopy=trust.slice(),flow=new Workflow(replay,registryCopy,trustCopy);
 const args=[pending.id,pending.digest,wire(candidate),wire(snapshot),wire(envelope)];
 return {flow,replay,pending,args,rows,journalRows,registryCopy,trustCopy};
}
test('consumed successful protocol fixture returns no outstanding request or signing authority',async()=>{
 const f=await fixture(),stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{const result=await f.flow.complete(...f.args);assert.equal(result.kind,'consumed-signature-checked-snapshot-not-enrollment-authority');
  assert(Object.isFrozen(result));for(const key of ['request','nonce','token','canSign','session'])assert(!(key in result));
  assert.equal(f.journalRows.get(f.pending.id).state,'consumed');await denied(f.flow.complete(...f.args));
 }finally{stub.mock.restore();}
});
test('real signature failure burns attempt before any retry',async()=>{
 const f=await fixture();await denied(f.flow.complete(...f.args));assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
 const stub=mock.method(crypto.subtle,'verify',async()=>assert.fail('replay reached verification'));
 try{await denied(f.flow.complete(...f.args));}finally{stub.mock.restore();}
});
test('malformed and oversized response buffers also burn the pending attempt',async()=>{
 for(const bad of [null,new Uint8Array(4097),new Uint8Array([255])]){
  const f=await fixture();f.args[4]=bad;await denied(f.flow.complete(...f.args));assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
 }
});
test('constructor owns pins and operation owns response snapshots',async()=>{
 const f=await fixture(),stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{f.registryCopy.fill(0);f.trustCopy.fill(0);const operation=f.flow.complete(...f.args);for(const bytes of f.args.slice(2))bytes.fill(0);
  assert.equal((await operation).review.snapshot.account,'account_1');
 }finally{stub.mock.restore();}
});
test('all five platforms have the same composed replay and signature path',async()=>{
 const stub=mock.method(crypto.subtle,'verify',async()=>true);
 try{for(const platform of ['windows','linux','android','ios','macos']){const f=await fixture(platform);assert.equal((await f.flow.complete(...f.args)).review.snapshot.platform,platform);}}
 finally{stub.mock.restore();}
});
test('wrong request digest burns state and cannot be repaired by retry',async()=>{
 const f=await fixture(),correct=f.args[1];f.args[1]='0'.repeat(64);await denied(f.flow.complete(...f.args));f.args[1]=correct;
 await denied(f.flow.complete(...f.args));assert.equal(f.journalRows.get(f.pending.id).state,'consumed');
});
test('restored SQL pending state cannot revive the workflow',async()=>{
 const f=await fixture();await denied(f.flow.complete(...f.args));f.rows.get(f.pending.id).state='pending';
 const stub=mock.method(crypto.subtle,'verify',async()=>assert.fail('restored replay reached verification'));
 try{await denied(f.flow.complete(...f.args));}finally{stub.mock.restore();}
});
test('same authority pin and fake replay object are rejected at composition',()=>{
 assert.throws(()=>new Workflow({},registry,trust),{message:'AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED'});
 const replay=new Replay({},{});assert.throws(()=>new Workflow(replay,registry,registry),{message:'AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED'});
});
