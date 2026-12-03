import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {test} from 'node:test';
import {canonical,digest} from '../src/I_Mortal-public-canonical.mjs';
import {UniswapSignedFinalityVerifier} from '../src/I_Mortal-uniswap-signed-finality-verifier.mjs';

const query=Object.freeze({protocol:'imortal-uniswap-v3-quote-finality-v1',chainId:8453,
 operationId:'00000000-0000-4000-8000-000000000001',requestDigest:'1'.repeat(64),
 phase:'before',blockNumber:'0x10',blockHash:'0x'+'2'.repeat(64)});
const domain='imortal-uniswap-v3-quote-finality-attestation-v1';

function fixture(){
 // Disposable fixture identity, generated in memory and never exported.
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const der=publicKey.export({format:'der',type:'spki'});
 const enrollment={chainId:query.chainId,witnessId:'3'.repeat(64),enrollmentRevision:1,
  keyFingerprint:createHash('sha256').update(der).digest('hex')};
 const profile={...enrollment,publicKeyHex:der.subarray(-32).toString('hex')};
 const state={times:[100,102,103],reads:0,currentness:0};
 const signed=(request=query,updates={},identity=enrollment)=>{
  const reply={queryDigest:digest(request),issuedAt:101,expiresAt:110,finalized:true,...updates};
  return {...reply,signature:sign(null,Buffer.from(canonical({domain,enrollment:identity,...reply})),privateKey).toString('hex')};
 };
 const transport={readSignedFinality(value){
  state.reads++;
  assert.ok(Object.isFrozen(value));
  return signed(value);
 }};
 const authority={readTrustedTime(){return state.times.shift();},isWitnessKeyCurrent(statement){
  assert.ok(Object.isFrozen(statement)&&Object.isFrozen(statement.enrollment));
  assert.deepEqual(statement.enrollment,enrollment);
  state.currentness++;
  return true;
 }};
 const client=()=>new UniswapSignedFinalityVerifier(profile,transport,authority);
 return {state,transport,authority,client,signed,profile,enrollment};
}

test('accepts fresh public fixture signatures for both quote phases',async()=>{
 for(const phase of ['before','after']){
  const f=fixture();
  assert.equal(await f.client().verifyFinalizedBlock({...query,phase}),true);
  assert.equal(f.state.reads,1);
  assert.equal(f.state.currentness,1);
 }
});

test('invalid request fields and active properties deny before callbacks',async()=>{
 let touches=0;
 for(const input of [{...query,chainId:324},{...query,chainId:'8453'},{...query,operationId:'bad'},
  {...query,phase:'both'},{...query,requestDigest:'0'.repeat(64)},{...query,blockNumber:'0x010'},
  {...query,blockHash:'0x'+'0'.repeat(64)},{...query,extra:true},
  {...query,get blockHash(){touches++;return query.blockHash;}}]){
  const f=fixture();
  assert.equal(await f.client().verifyFinalizedBlock(input),false);
  assert.equal(f.state.reads,0);
  assert.deepEqual(f.state.times,[100,102,103]);
 }
 assert.equal(touches,0);
});

test('signed proof cannot transfer across a quote, phase, block, or enrollment',async()=>{
 for(const change of [{operationId:'00000000-0000-4000-8000-000000000002'},
  {requestDigest:'4'.repeat(64)},{phase:'after'},{blockHash:'0x'+'5'.repeat(64)},
  {blockNumber:'0x11'}]){
  const f=fixture();
  f.transport.readSignedFinality=()=>f.signed({...query,...change});
  assert.equal(await f.client().verifyFinalizedBlock(query),false);
  assert.equal(f.state.currentness,0);
 }
 const f=fixture();
 f.transport.readSignedFinality=()=>f.signed(query,{}, {...f.enrollment,enrollmentRevision:2});
 assert.equal(await f.client().verifyFinalizedBlock(query),false);
 assert.equal(f.state.currentness,0);
});

test('nonfinal, stale, oversized-window, expired and invalid signatures deny',async()=>{
 for(const update of [{finalized:false},{issuedAt:99},{expiresAt:15102},{expiresAt:102},
  {signature:'0'.repeat(128)}]){
  const f=fixture();
  f.transport.readSignedFinality=()=>({...f.signed(query,update),...update});
  assert.equal(await f.client().verifyFinalizedBlock(query),false);
  assert.equal(f.state.currentness,0);
 }
});

test('revocation, expiry during currentness, clock rollback and method drift deny',async()=>{
 for(const alter of [
  f=>{f.authority.isWitnessKeyCurrent=()=>false;},
  f=>{f.state.times[2]=110;},
  f=>{f.state.times[2]=101;},
  f=>{f.authority.isWitnessKeyCurrent=()=>{f.transport.readSignedFinality=()=>null;return true;};},
 ]){
  const f=fixture();alter(f);
  assert.equal(await f.client().verifyFinalizedBlock(query),false);
 }
});

test('requires a chain-scoped matching public key and distinct authority and transport',()=>{
 const f=fixture();
 for(const update of [{chainId:324},{keyFingerprint:'4'.repeat(64)},{enrollmentRevision:0}]){
  assert.throws(()=>new UniswapSignedFinalityVerifier({...f.profile,...update},f.transport,f.authority),
   {message:'UNISWAP_SIGNED_FINALITY_REQUIRED'});
 }
 assert.throws(()=>new UniswapSignedFinalityVerifier(f.profile,f.transport,f.transport),
  {message:'UNISWAP_SIGNED_FINALITY_REQUIRED'});
});

test('only releases the original matching evidence pair once',async()=>{
 const f=fixture();
 f.state.times=[100,102,103,100,102,103,104,104];
 const verifier=f.client();
 const after={...query,phase:'after'};
 assert.equal(await verifier.verifyFinalizedBlock(query),true);
 assert.equal(await verifier.verifyFinalizedBlock(after),true);
 assert.equal(await verifier.areFinalityChecksCurrent({...query},after),false);
 assert.equal(await verifier.areFinalityChecksCurrent(after,query),false);
 assert.equal(await verifier.areFinalityChecksCurrent(query,after),true);
 assert.equal(await verifier.areFinalityChecksCurrent(query,after),false);
 assert.equal(f.state.currentness,4);
});
