import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {test} from 'node:test';
import {canonical,digest} from '../src/I_Mortal-public-canonical.mjs';
import {ZksyncV3SignedFinalityWitness} from '../src/I_Mortal-zksync-v3-signed-finality-witness.mjs';

const denied={message:'SIGNED_ZKSYNC_FINALITY_WITNESS_REQUIRED'};
const scope={operationId:'1'.repeat(64),peerIds:['2'.repeat(64),'3'.repeat(64)],
 planSha256:'4'.repeat(64),claimId:'5'.repeat(64)};
const peerId=scope.peerIds[0],blockHash='0x'+'6'.repeat(64);
const operationId=digest({protocol:'imortal-zksync-v3-quote-peer-v1',operationId:scope.operationId,peerId});
const request={jsonrpc:'2.0',id:operationId+'.before.2',method:'eth_getBlockByNumber',params:['finalized',false]};
const anchorRequest={chainId:324,blockHash,request,
 requestDigest:digest({protocol:'imortal-zksync-v3-anchor-read-v1',chainId:324,blockHash,request})};
const query={protocol:'imortal-zksync-v3-finality-witness-v1',scope,peerId,anchorRequest,
 finalizedHead:{number:'0x10',hash:blockHash},previousFinalizedHead:null,otherPeerFinalizedHead:null};

function fixture(){
 // This key is generated in memory for the fixture and is never exported.
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const der=publicKey.export({format:'der',type:'spki'});
 const keyFingerprint=createHash('sha256').update(der).digest('hex');
 const publicKeyHex=der.subarray(-32).toString('hex');
 const enrollment={keyFingerprint,witnessId:'8'.repeat(64),enrollmentRevision:2,planSha256:scope.planSha256};
 const profile={...enrollment,publicKeyHex};
 const state={now:100,keyCurrent:true,reads:0,policyChecks:0};
 const reply={protocol:'imortal-zksync-v3-finality-witness-reply-v1',requestDigest:digest(query),
  claimId:scope.claimId,peerId,ancestryVerified:true,witness:{chainId:324,operationId,reviewedBlockHash:blockHash,
   finalizedBlockHash:blockHash,finalizedBlockNumber:'0x10',requestDigest:anchorRequest.requestDigest}};
 const signed=(overrides={})=>{
  const {reply:result=reply,issuedAt=100,expiresAt=110,profile:identity=enrollment}=overrides;
  const payload={domain:'imortal-zksync-v3-finality-witness-attestation-v2',
   enrollment:identity,issuedAt,expiresAt,reply:result};
  return {reply:result,issuedAt,expiresAt,signature:sign(null,Buffer.from(canonical(payload)),privateKey).toString('hex')};
 };
 const transport={readSignedFinalityWitness(value){
  state.reads++;
  assert.deepEqual(value,query);
  return signed();
 }};
 const authority={readTrustedTime(){return state.now;},isWitnessKeyCurrent(statement){
  state.policyChecks++;
  assert.deepEqual(statement.enrollment,enrollment);
  return state.keyCurrent;
 }};
 const client=(selected=profile)=>new ZksyncV3SignedFinalityWitness(selected,transport,authority);
 return {state,reply,signed,transport,authority,client,profile,enrollment};
}

test('a valid public signature releases only the exact frozen witness',async()=>{
 const f=fixture();
 const reply=await f.client().readFinalityWitness(query);
 assert.deepEqual(reply,f.reply);
 assert.ok(Object.isFrozen(reply)&&Object.isFrozen(reply.witness));
 assert.equal(f.state.policyChecks,1);
});

test('wrong request, result scope, or signature is rejected before key currentness',async()=>{
 for(const change of [
  f=>({...f.signed(),signature:'0'.repeat(128)}),
  f=>f.signed({reply:{...f.reply,requestDigest:'7'.repeat(64)}}),
  f=>f.signed({reply:{...f.reply,ancestryVerified:false}}),
  f=>f.signed({reply:{...f.reply,witness:{...f.reply.witness,finalizedBlockNumber:'0x11'}}}),
 ]){
  const f=fixture();
  f.transport.readSignedFinalityWitness=()=>change(f);
  await assert.rejects(f.client().readFinalityWitness(query),denied);
  assert.equal(f.state.policyChecks,0);
 }
});

test('expired, revoked, or rolled-back trust time withholds the signed witness',async()=>{
 const expired=fixture();
 const times=[100,110];
 expired.authority.readTrustedTime=()=>times.shift();
 await assert.rejects(expired.client().readFinalityWitness(query),denied);
 const revoked=fixture();
 revoked.state.keyCurrent=false;
 await assert.rejects(revoked.client().readFinalityWitness(query),denied);
 const rollback=fixture();
 const rolledBack=[100,102,101];
 rollback.authority.readTrustedTime=()=>rolledBack.shift();
 await assert.rejects(rollback.client().readFinalityWitness(query),denied);
 assert.equal(rollback.state.policyChecks,1);
});

test('requires a valid start clock and evidence issued during the request',async()=>{
 const invalid=fixture();
 invalid.state.now=-1;
 await assert.rejects(invalid.client().readFinalityWitness(query),denied);
 assert.equal(invalid.state.reads,0);

 const stale=fixture();
 stale.state.now=101;
 await assert.rejects(stale.client().readFinalityWitness(query),denied);
 assert.equal(stale.state.reads,1);
 assert.equal(stale.state.policyChecks,0);
});

test('a substituted anchor request denies before the witness transport',async()=>{
 const f=fixture();
 await assert.rejects(f.client().readFinalityWitness({
  ...query,anchorRequest:{...anchorRequest,requestDigest:'7'.repeat(64)},
 }),denied);
 assert.equal(f.state.reads,0);
});

test('requires the approved key fingerprint, exact plan, and a distinct witness identity',async()=>{
 const f=fixture();
 assert.throws(()=>f.client({...f.profile,keyFingerprint:'9'.repeat(64)}),denied);
 await assert.rejects(f.client({...f.profile,planSha256:'9'.repeat(64)}).readFinalityWitness(query),denied);
 await assert.rejects(f.client({...f.profile,witnessId:peerId}).readFinalityWitness(query),denied);
 assert.equal(f.state.reads,0);
});

test('a receipt signed for an older witness enrollment revision is denied',async()=>{
 const f=fixture();
 f.transport.readSignedFinalityWitness=()=>f.signed({profile:{...f.enrollment,enrollmentRevision:1}});
 await assert.rejects(f.client().readFinalityWitness(query),denied);
 assert.equal(f.state.policyChecks,0);
});
