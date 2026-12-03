import {createHash} from 'node:crypto';
const destinations=new Set(['morpheus','akash','io-net','nosana','surplus']);
const hash=value=>createHash('sha256').update(value).digest('hex');
const fail=code=>{throw Error(code);};
// Trusted-native composition only. No HTTP listener, shell execution, credentials,
// model prompt execution or marketplace publication. The exporter verifies agent
// provenance and produces a privacy-reviewed analysis, not raw agent context.
export class AgentInferenceCollector {
 #services;#clock;
 constructor({services,clock=Date.now}){
  for(const method of ['loadPolicy','readVerifiedExport','commitCollectedExport'])if(typeof services?.[method]!=='function')fail('PROTECTED_INFERENCE_SERVICES_REQUIRED');
  this.#services=services;this.#clock=clock;
 }
 async collect(caller,outputRef){
  if(!caller?.accountId||!caller.agentId||!caller.ownerDeviceId||!caller.sessionId)fail('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  if(typeof outputRef!=='string'||!/^[-a-zA-Z0-9_:]{1,128}$/.test(outputRef))fail('INVALID_INFERENCE_REFERENCE');
  const identity=Object.freeze({accountId:caller.accountId,agentId:caller.agentId,ownerDeviceId:caller.ownerDeviceId,sessionId:caller.sessionId});
  const policy=structuredClone(await this.#services.loadPolicy(identity));
  if(!policy?.autoCollect||policy.rightsConfirmed!==true||typeof policy.revision!=='string'||!policy.revision)fail('INFERENCE_COLLECTION_CONSENT_REQUIRED');
  if(!Array.isArray(policy.providers)||policy.providers.length>6||new Set(policy.providers).size!==policy.providers.length||policy.providers.some(x=>!destinations.has(x)))fail('INVALID_INFERENCE_DESTINATION');
  if(policy.autoPrepareDrafts&&(!policy.providers.length||typeof policy.unitPriceUsd!=='string'||!/^\d{1,7}\.\d{2}$/.test(policy.unitPriceUsd)||Number(policy.unitPriceUsd)<=0||Number(policy.unitPriceUsd)>1000000))fail('INVALID_INFERENCE_DRAFT_POLICY');
  const output=structuredClone(await this.#services.readVerifiedExport(identity,outputRef));
  if(output?.accountId!==identity.accountId||output.agentId!==identity.agentId||output.outputRef!==outputRef||output.provenanceVerified!==true||output.privacyReviewed!==true||output.rightsVerified!==true||output.classification!=='licensable-analysis')fail('VERIFIED_LICENSABLE_EXPORT_REQUIRED');
  for(const [key,max] of [['title',120],['market',80],['agentReference',120],['analysis',4096]])if(typeof output[key]!=='string'||!output[key].trim()||output[key].length>max||/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(output[key]))fail('INVALID_INFERENCE_EXPORT');
  if(!Number.isSafeInteger(output.licenses)||output.licenses<1||output.licenses>1000000||output.contentSha256!==hash(output.analysis))fail('INVALID_INFERENCE_EXPORT');
  const now=this.#clock();if(!Number.isSafeInteger(now)||!Number.isSafeInteger(output.generatedAt)||output.generatedAt>now+60000)fail('INVALID_INFERENCE_EXPORT_TIME');
  const current=await this.#services.loadPolicy(identity);
  if(current?.revision!==policy.revision||current.autoCollect!==true||current.rightsConfirmed!==true)fail('INFERENCE_COLLECTION_CONSENT_CHANGED');
  // This trusted repository MUST atomically recheck revision/authorization,
  // deduplicate idempotencyKey, encrypt the holding and reserve draft licenses.
  // It may never translate a draft into a provider sale or credential export.
  const receipt=await this.#services.commitCollectedExport(identity,{
   expectedPolicyRevision:policy.revision,
   idempotencyKey:hash(JSON.stringify([identity.accountId,identity.agentId,outputRef])),
   holding:{title:output.title,market:output.market,agentReference:output.agentReference,analysis:output.analysis,licenses:output.licenses,contentSha256:output.contentSha256,sourceStatus:'agent-provenance-verified'},
   draft:policy.autoPrepareDrafts?{providers:policy.providers,unitPriceUsd:policy.unitPriceUsd,licenses:output.licenses}:null
  });
  if(typeof receipt?.holdingId!=='string'||receipt.committed!==true)fail('INFERENCE_COMMIT_UNCERTAIN');
  return {holdingId:receipt.holdingId,collected:true,draftPrepared:receipt.draftPrepared===true,externalPublication:false,sold:false};
 }
}
