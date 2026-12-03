import {createHash} from 'node:crypto';
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
const endpoint='https://api.surplusintelligence.ai/v1/seller/offers';
const fail=code=>{throw Error(code);};
async function jsonBounded(response){
 if(!response.ok||!response.headers.get('content-type')?.includes('application/json'))fail('SURPLUS_PROVIDER_RESPONSE_UNVERIFIED');
 try{return await readBoundedResponseJson(response,{maximum:65536,timeoutMs:15000});}catch{fail('SURPLUS_PROVIDER_RESPONSE_UNVERIFIED');}
}
// Native/server composition only. Account enrollment/signing is separate. Only a
// scoped inference-serving credential may be shared with Surplus; never a wallet,
// device authentication, exchange or general vault credential. No browser input
// supplies an endpoint, key, signature or offer body.
export class SurplusSellerAdapter {
 #services;#vault;#outbox;#fetch;#enabled;
 constructor({services,vault,outbox,fetcher=fetch,livePublicationEnabled=false}){
  for(const method of ['approvedPublication','stillAuthorized'])if(typeof services?.[method]!=='function')fail('PROTECTED_SELLER_AUTHORIZATION_REQUIRED');
  if(typeof vault?.scopedCredential!=='function')fail('PROTECTED_SELLER_CREDENTIALS_REQUIRED');
  for(const method of ['reserve','published','cancel','uncertain'])if(typeof outbox?.[method]!=='function')fail('DURABLE_SELLER_OUTBOX_REQUIRED');
  this.#services=services;this.#vault=vault;this.#outbox=outbox;this.#fetch=fetcher;this.#enabled=livePublicationEnabled===true;
 }
 async publish(session,publicationRef){
  try{return await this.#publish(session,publicationRef);}
  catch(e){
   const codes=new Set(['LIVE_INFERENCE_PUBLICATION_DISABLED','INVALID_PUBLICATION_REFERENCE','APPROVED_SELLER_DEPLOYMENT_REQUIRED','APPROVED_SERVING_ENDPOINT_REQUIRED','INVALID_SURPLUS_OFFER_POLICY','SELLER_AUTHORIZATION_REVOKED','SELLER_OUTBOX_INTEGRITY_FAILURE','SELLER_PUBLICATION_PENDING_OR_UNCERTAIN','SELLER_PUBLICATION_UNCERTAIN','SELLER_PUBLICATION_NOT_SENT','PUBLICATION_REQUEST_CONFLICT']);
   throw Error(codes.has(e?.message)?e.message:'SELLER_SERVICE_UNAVAILABLE');
  }
 }
 async #publish(session,publicationRef){
  if(!this.#enabled)fail('LIVE_INFERENCE_PUBLICATION_DISABLED');
  if(typeof publicationRef!=='string'||!/^[-a-zA-Z0-9_:]{1,128}$/.test(publicationRef))fail('INVALID_PUBLICATION_REFERENCE');
  const approval=structuredClone(await this.#services.approvedPublication(session,publicationRef));
  if(!approval?.accountId||approval.providerId!=='surplus'||approval.ref!==publicationRef||approval.sellerEnrollmentVerified!==true||approval.productionSchemaApproved!==true||approval.deploymentAttested!==true||approval.publicAnalysisOnly!==true||approval.commercialRightsApproved!==true||!approval.revision||!approval.serviceId||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(approval.idempotencyKey??''))fail('APPROVED_SELLER_DEPLOYMENT_REQUIRED');
  let url;try{url=new URL(approval.servingBaseUrl);}catch{fail('APPROVED_SERVING_ENDPOINT_REQUIRED');}
  if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||url.origin!==approval.approvedServingOrigin||approval.servingEndpointVerified!==true)fail('APPROVED_SERVING_ENDPOINT_REQUIRED');
  if(!/^[-a-zA-Z0-9_.:/]{1,120}$/.test(approval.model??'')||typeof approval.costMultiplier!=='number'||!Number.isFinite(approval.costMultiplier)||approval.costMultiplier<=0||approval.costMultiplier>1||!Number.isFinite(approval.dailyCapUsd)||approval.dailyCapUsd<=0||approval.dailyCapUsd>10000)fail('INVALID_SURPLUS_OFFER_POLICY');
  const account=approval.accountId;
  const publicPlan={account,serviceId:approval.serviceId,model:approval.model,endpoint:url.href,revision:approval.revision,multiplier:approval.costMultiplier,dailyCap:approval.dailyCapUsd,sellerCredentialRef:approval.sellerCredentialRef,servingCredentialRef:approval.servingCredentialRef};
  const digest=createHash('sha256').update(JSON.stringify(publicPlan)).digest('hex');
  if(await this.#services.stillAuthorized(session,approval)!==true)fail('SELLER_AUTHORIZATION_REVOKED');
  const reservation=await this.#outbox.reserve({accountId:account,providerId:'surplus',ref:publicationRef,idempotencyKey:approval.idempotencyKey,digest});
  if(reservation?.status==='published'){
   if(typeof reservation.offerId!=='string'||!/^[-a-zA-Z0-9_]{1,160}$/.test(reservation.offerId))fail('SELLER_OUTBOX_INTEGRITY_FAILURE');
   return {providerId:'surplus',offerId:reservation.offerId,published:true,sold:false,paid:false};
  }
  if(reservation?.status!=='reserved')fail('SELLER_PUBLICATION_PENDING_OR_UNCERTAIN');
  let sent=false;
  try{
   const seller=await this.#vault.scopedCredential(account,approval.sellerCredentialRef,{providerId:'surplus',role:'seller'});
   const serving=await this.#vault.scopedCredential(account,approval.servingCredentialRef,{serviceId:approval.serviceId,role:'public-inference-only',origin:url.origin});
   if(typeof seller!=='string'||!/^si_seller_[a-zA-Z0-9_-]{8,512}$/.test(seller)||typeof serving!=='string'||!/^[-a-zA-Z0-9_.]{16,512}$/.test(serving))fail('SCOPED_INFERENCE_CREDENTIAL_REQUIRED');
   if(await this.#services.stillAuthorized(session,approval)!==true)fail('SELLER_AUTHORIZATION_REVOKED');
   sent=true;
   const response=await this.#fetch(endpoint,{method:'POST',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(15000),headers:{'Content-Type':'application/json',Authorization:'Bearer '+seller,'Idempotency-Key':approval.idempotencyKey},body:JSON.stringify({model:approval.model,api_key:serving,seller_base_url:url.href,pricing_mode:'cost_multiplier',cost_multiplier:approval.costMultiplier,cap_daily_usd:approval.dailyCapUsd})});
   const offer=await jsonBounded(response);
   // The exact production response contract must be pinned/accepted by the
   // operator before enabling this adapter. Unknown schemas remain uncertain.
   if(typeof offer.id!=='string'||!/^[-a-zA-Z0-9_]{1,160}$/.test(offer.id)||offer.model!==approval.model)fail('SURPLUS_OFFER_CONFIRMATION_UNVERIFIED');
   await this.#outbox.published({accountId:account,ref:publicationRef,digest,offerId:offer.id});
   return {providerId:'surplus',offerId:offer.id,published:true,sold:false,paid:false};
  }catch(e){
   if(sent){await this.#outbox.uncertain({accountId:account,ref:publicationRef,digest});fail('SELLER_PUBLICATION_UNCERTAIN');}
   await this.#outbox.cancel({accountId:account,ref:publicationRef,digest});
   fail('SELLER_PUBLICATION_NOT_SENT');
  }
 }
}
