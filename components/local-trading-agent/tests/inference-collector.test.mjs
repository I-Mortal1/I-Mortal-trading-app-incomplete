import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {AgentInferenceCollector} from '../src/inference-collector.mjs';
const caller={accountId:'account-a',agentId:'agent-a',ownerDeviceId:'device-a',sessionId:'session-a'};
function fixture(){
 let policy={revision:'v1',autoCollect:true,rightsConfirmed:true,autoPrepareDrafts:true,providers:['surplus'],unitPriceUsd:'2.50'};
 const analysis='Owned market analytics';
 const output={accountId:'account-a',agentId:'agent-a',outputRef:'output:1',provenanceVerified:true,privacyReviewed:true,rightsVerified:true,classification:'licensable-analysis',title:'BTC analysis',market:'BTC/USD',agentReference:'model-v1',analysis,licenses:2,contentSha256:createHash('sha256').update(analysis).digest('hex'),generatedAt:1000};
 const commits=[],stored=new Map();
 const services={loadPolicy:async()=>policy,readVerifiedExport:async()=>output,commitCollectedExport:async(identity,request)=>{
  if(request.expectedPolicyRevision!==policy.revision||!policy.autoCollect)throw Error('CONSENT_REVOKED');
  commits.push(request);if(!stored.has(request.idempotencyKey))stored.set(request.idempotencyKey,{holdingId:'holding-1',committed:true,draftPrepared:Boolean(request.draft)});
  return stored.get(request.idempotencyKey);
 }};
 return {collector:new AgentInferenceCollector({services,clock:()=>2000}),output,services,commits,stored,policy,setPolicy:value=>{policy=value;}};
}
test('verified output collection prepares internal draft and never returns content or sale',async()=>{
 const f=fixture(),result=await f.collector.collect(caller,'output:1');
 assert.deepEqual(result,{holdingId:'holding-1',collected:true,draftPrepared:true,externalPublication:false,sold:false});
 assert.equal(f.commits[0].holding.sourceStatus,'agent-provenance-verified');assert.deepEqual(f.commits[0].draft.providers,['surplus']);assert.equal(JSON.stringify(result).includes(f.output.analysis),false);
});
test('duplicate output uses one durable idempotency identity',async()=>{const f=fixture();await f.collector.collect(caller,'output:1');await f.collector.collect(caller,'output:1');assert.equal(f.stored.size,1);});
test('account or agent mismatch cannot be stored',async()=>{for(const field of ['accountId','agentId','outputRef']){const f=fixture();f.output[field]='other';await assert.rejects(f.collector.collect(caller,'output:1'),/VERIFIED_LICENSABLE/);assert.equal(f.commits.length,0);}});
test('unreviewed, unowned or unsigned outputs cannot be stored',async()=>{for(const field of ['provenanceVerified','privacyReviewed','rightsVerified']){const f=fixture();f.output[field]=false;await assert.rejects(f.collector.collect(caller,'output:1'),/VERIFIED_LICENSABLE/);}});
test('consent revoked during export stops collection',async()=>{const f=fixture();f.services.readVerifiedExport=async()=>{f.setPolicy({...f.policy,revision:'v2',autoCollect:false});return f.output;};await assert.rejects(f.collector.collect(caller,'output:1'),/CONSENT_CHANGED/);assert.equal(f.commits.length,0);});
test('invalid destination and altered or oversized payloads rejected',async()=>{for(const provider of ['https://attacker.example','bittensor']){const f=fixture();f.policy.providers=[provider];await assert.rejects(f.collector.collect(caller,'output:1'),/DESTINATION/);assert.equal(f.commits.length,0);}for(const value of ['changed','x'.repeat(4097)]){const g=fixture();g.output.analysis=value;await assert.rejects(g.collector.collect(caller,'output:1'),/INVALID_INFERENCE_EXPORT/);}});
test('missing services, native identity, consent and raw paths rejected',async()=>{assert.throws(()=>new AgentInferenceCollector({services:{}}),/PROTECTED/);const f=fixture();await assert.rejects(f.collector.collect({},'output:1'),/SESSION/);await assert.rejects(f.collector.collect(caller,'../../keys'),/REFERENCE/);f.policy.rightsConfirmed=false;await assert.rejects(f.collector.collect(caller,'output:1'),/CONSENT/);});
test('uncertain commit never becomes a sale or success',async()=>{const f=fixture();f.services.commitCollectedExport=async()=>({committed:false});await assert.rejects(f.collector.collect(caller,'output:1'),/UNCERTAIN/);});
