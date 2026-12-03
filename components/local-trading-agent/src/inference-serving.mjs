import {createHash,randomUUID} from 'node:crypto';
const error=code=>{throw Error(code);};
const integer=(x,max)=>Number.isSafeInteger(x)&&x>=0&&x<=max;
function requestBody(value){
 if(!value||Object.keys(value).some(k=>!['requestId','model','messages','max_tokens','stream'].includes(k))||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value.requestId??'')||!/^[-a-zA-Z0-9_.:]{1,120}$/.test(value.model??'')||!integer(value.max_tokens,8192)||value.max_tokens<1||value.stream!==undefined&&value.stream!==false||!Array.isArray(value.messages)||!value.messages.length||value.messages.length>32)error('INVALID_PUBLIC_INFERENCE_REQUEST');
 for(const message of value.messages)if(!message||Object.keys(message).some(k=>!['role','content'].includes(k))||!['user','assistant'].includes(message.role)||typeof message.content!=='string'||!message.content.trim())error('INVALID_PUBLIC_INFERENCE_REQUEST');
 if(value.messages.at(-1).role!=='user'||Buffer.byteLength(JSON.stringify(value))>32768)error('INVALID_PUBLIC_INFERENCE_REQUEST');
 return structuredClone(value);
}
function sameService(a,b){
 const fields=['id','ownerAccountId','model','revision','inputRateMicrousdPerMillion','outputRateMicrousdPerMillion','dailyCostLimitMicrousd','maxRequestsPerDay','maxConcurrentRequests'];
 return fields.every(key=>a[key]===b[key]);
}
function micros(tokens,rate){return Number((BigInt(tokens)*BigInt(rate)+999999n)/1000000n);}
// Dedicated public-analysis runtime. No trading service, wallet, signer, shell,
// exchange tools, retrieval URLs, filesystem handles or private user context are
// accepted here. Production composition must attest/isolate the model worker.
export class InferenceServingCoordinator {
 #services;#meter;#executor;#clock;#lastNow=-1;
 constructor({services,meter,executor,clock=Date.now}){
  for(const name of ['authenticateBuyer','approvedService','authorizeUsage'])if(typeof services?.[name]!=='function')error('PROTECTED_INFERENCE_SERVING_REQUIRED');
  for(const name of ['reserve','complete','uncertain','cancel'])if(typeof meter?.[name]!=='function')error('DURABLE_INFERENCE_METER_REQUIRED');
  if(typeof executor?.countPublicTokens!=='function'||typeof executor?.runPublicAnalysis!=='function')error('ISOLATED_ANALYSIS_EXECUTOR_REQUIRED');
  this.#services=services;this.#meter=meter;this.#executor=executor;this.#clock=clock;
 }
 #now(){const now=this.#clock();if(!integer(now,Number.MAX_SAFE_INTEGER)||now<this.#lastNow)error('TRUSTED_INFERENCE_TIME_REQUIRED');this.#lastNow=now;return now;}
 async #context(session,body){
  const buyer=structuredClone(await this.#services.authenticateBuyer(session));
  if(!buyer?.buyerId||!buyer.serviceId||!integer(buyer.expiresAt,Number.MAX_SAFE_INTEGER)||buyer.expiresAt<=this.#now())error('INFERENCE_BUYER_AUTHORIZATION_REQUIRED');
  const service=structuredClone(await this.#services.approvedService(buyer.serviceId));
  if(!service?.id||service.id!==buyer.serviceId||!service.ownerAccountId||service.model!==body.model||service.active!==true||!service.revision||service.deploymentAttested!==true||service.privacyIsolationVerified!==true||service.commercialRightsApproved!==true||service.publicInferenceOnly!==true)error('APPROVED_ISOLATED_MODEL_REQUIRED');
  for(const name of ['inputRateMicrousdPerMillion','outputRateMicrousdPerMillion'])if(!integer(service[name],1000000000000))error('INVALID_INFERENCE_PRICE_POLICY');
  if(!integer(service.dailyCostLimitMicrousd,10000000000)||service.dailyCostLimitMicrousd<1||!integer(service.maxRequestsPerDay,1000000)||service.maxRequestsPerDay<1||!integer(service.maxConcurrentRequests,32)||service.maxConcurrentRequests<1)error('INVALID_INFERENCE_PRICE_POLICY');
  if(await this.#services.authorizeUsage(buyer,service)!==true)error('INFERENCE_USAGE_AUTHORIZATION_REQUIRED');
  return {buyer,service};
 }
 async serve(session,input){
  try{return await this.#serve(session,input);}
  catch(e){
   const publicCodes=new Set(['INVALID_PUBLIC_INFERENCE_REQUEST','INFERENCE_BUYER_AUTHORIZATION_REQUIRED','APPROVED_ISOLATED_MODEL_REQUIRED','INVALID_INFERENCE_PRICE_POLICY','INFERENCE_USAGE_AUTHORIZATION_REQUIRED','VERIFIED_TOKEN_COUNT_REQUIRED','INFERENCE_BUYER_COST_LIMIT','INFERENCE_REQUEST_CONFLICT','INFERENCE_REQUEST_PENDING_OR_UNCERTAIN','INFERENCE_DAILY_LIMIT','INFERENCE_CONCURRENT_LIMIT','INFERENCE_USAGE_INTEGRITY_FAILURE','INFERENCE_AUTHORIZATION_CHANGED','INFERENCE_EXECUTION_UNCERTAIN','TRUSTED_INFERENCE_TIME_REQUIRED']);
   throw Error(publicCodes.has(e?.message)?e.message:'INFERENCE_SERVICE_UNAVAILABLE');
  }
 }
 async #serve(session,input){
  const body=requestBody(input),{buyer,service}=await this.#context(session,body);
  const promptTokens=await this.#executor.countPublicTokens({deploymentRevision:service.revision,model:body.model,messages:body.messages});
  if(!integer(promptTokens,32768)||promptTokens<1)error('VERIFIED_TOKEN_COUNT_REQUIRED');
  const maxCostMicrousd=micros(promptTokens,service.inputRateMicrousdPerMillion)+micros(body.max_tokens,service.outputRateMicrousdPerMillion);
  if(!integer(maxCostMicrousd,10000000000)||!integer(buyer.maxChargeMicrousd,10000000000)||maxCostMicrousd>buyer.maxChargeMicrousd)error('INFERENCE_BUYER_COST_LIMIT');
  const key={ownerAccountId:service.ownerAccountId,buyerId:buyer.buyerId,serviceId:service.id,requestId:body.requestId};
  const requestHash=createHash('sha256').update(JSON.stringify({body,revision:service.revision})).digest('hex');
  const reservation=await this.#meter.reserve({...key,requestHash,revision:service.revision,maxCostMicrousd,dailyCostLimitMicrousd:service.dailyCostLimitMicrousd,maxRequestsPerDay:service.maxRequestsPerDay,maxConcurrentRequests:service.maxConcurrentRequests,now:this.#now()});
  if(reservation.status==='completed')return reservation.response;
  let executed=false;
  try{
   const current=await this.#context(session,body);
   if(current.buyer.buyerId!==buyer.buyerId||!sameService(current.service,service)||current.buyer.maxChargeMicrousd<maxCostMicrousd)error('INFERENCE_AUTHORIZATION_CHANGED');
   executed=true;
   const controller=new AbortController();let timer;
   let result;
   try{
    result=await Promise.race([
     this.#executor.runPublicAnalysis({deploymentRevision:service.revision,model:body.model,messages:body.messages,maxOutputTokens:body.max_tokens,tools:[],signal:controller.signal}),
     new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(Error('INFERENCE_EXECUTOR_TIMEOUT'));},30000);})
    ]);
   }finally{clearTimeout(timer);}
   if(!result||typeof result.text!=='string'||Buffer.byteLength(result.text)>65536||!integer(result.outputTokens,body.max_tokens)||result.promptTokens!==promptTokens||result.provenanceVerified!==true)error('INVALID_PUBLIC_INFERENCE_RESPONSE');
   const final=await this.#context(session,body);
   if(final.buyer.buyerId!==buyer.buyerId||!sameService(final.service,service)||final.buyer.maxChargeMicrousd<maxCostMicrousd)error('INFERENCE_AUTHORIZATION_CHANGED');
   const response={id:'imortal-'+randomUUID(),object:'chat.completion',model:body.model,choices:[{index:0,message:{role:'assistant',content:result.text},finish_reason:'stop'}],usage:{prompt_tokens:promptTokens,completion_tokens:result.outputTokens,total_tokens:promptTokens+result.outputTokens}};
   const actualCostMicrousd=micros(promptTokens,service.inputRateMicrousdPerMillion)+micros(result.outputTokens,service.outputRateMicrousdPerMillion);
   await this.#meter.complete({...key,actualCostMicrousd,response});return response;
  }catch(e){
   // After execution starts, a timeout does not prove zero cost. Keep its
   // reservation until a verified reconciliation; never automatically retry.
   if(executed)await this.#meter.uncertain(key);else await this.#meter.cancel(key);
   throw Error(executed?'INFERENCE_EXECUTION_UNCERTAIN':e.message);
  }
 }
}
