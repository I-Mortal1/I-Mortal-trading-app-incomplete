import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
import {randomBytes,createHash} from 'node:crypto';
// Pinned @nosana/connect core/discovery.ts, revision
// 33b7dc94b6b9207c9fba548ea1b89ed3da1d88c3. Source differs from its README.
export const NOSANA_ISSUER='https://dashboard.k8s.prd.nosana.com/api/auth';
const fail=code=>{throw Error(code);};
const same=(a,b)=>['accountId','agentId','ownerDeviceId','sessionId'].every(k=>a?.[k]&&a[k]===b?.[k]);
const token=value=>typeof value==='string'&&value.length>=16&&value.length<=16384&&!/[\s\x00-\x1f\x7f]/.test(value);
// Native-only adapter. The host must own an approved Connected App and present
// a system authorization session. Neither credentials nor callback URLs come
// from the WebView. Access-only connection: no refresh/offline signing authority.
export class NosanaAccountOAuth {
 #host;#fetch;#clock;
 constructor({nativeHost,fetchImpl,clock=Date.now}){this.#host=nativeHost;this.#fetch=fetchImpl;this.#clock=clock;}
 // I_Mortal: public host flags cannot establish protected enrollment acceptance.
 get available(){return false;}
 async #request(path,{body,accessToken}={}){
  requireAcceptedTreasuryJitSigning();
  // Permanently retire the legacy host-token route; no future gate-only revival.
  fail('INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED');
  let response;
  try{response=await this.#fetch(NOSANA_ISSUER+path,{method:body?'POST':'GET',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(15000),headers:{Accept:'application/json',...(body?{'Content-Type':'application/x-www-form-urlencoded'}:{}),...(accessToken?{Authorization:'Bearer '+accessToken}:{})},...(body?{body:body.toString()}:{})});}catch{fail('INFERENCE_ACCOUNT_UNAVAILABLE');}
  if(!response.ok||!response.headers.get('content-type')?.includes('application/json'))fail('INFERENCE_ACCOUNT_AUTHENTICATION_FAILED');
  try{return await readBoundedResponseJson(response,{maximum:65536,timeoutMs:15000});}catch{fail('INFERENCE_ACCOUNT_UNAVAILABLE');}
 }
 async connect(options){
  requireAcceptedTreasuryJitSigning();
  // Permanently retire the legacy host-token route; no future gate-only revival.
  fail('INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED');
  const {caller,authenticate,reserve,save,uncertain}=options;
  if(!this.available)fail('INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED');
  const config=await this.#host.approvedInferenceOAuthConfiguration(caller,{providerId:'nosana',issuer:NOSANA_ISSUER});
  // This is a trusted native external-service approval, not browser configuration.
  if(config?.approved!==true||config.issuer!==NOSANA_ISSUER||!/^stcl_[A-Za-z0-9_-]{8,160}$/.test(config.clientId??''))fail('INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED');
  let redirect;try{redirect=new URL(config.redirectUri);}catch{fail('INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED');}
  if(redirect.protocol!=='https:'||redirect.username||redirect.password||redirect.search||redirect.hash||redirect.pathname!=='/auth/inference/nosana/callback')fail('INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED');
  const started=this.#clock();if(!Number.isSafeInteger(started)||started<0)fail('INFERENCE_ACCOUNT_UNAVAILABLE');
  const state=randomBytes(32).toString('base64url'),verifier=randomBytes(32).toString('base64url');
  const current=async()=>{const now=this.#clock();if(!Number.isSafeInteger(now)||now<started||now-started>=300000||!same(caller,await authenticate()))fail('AUTHENTICATED_NATIVE_SESSION_REQUIRED');};
  await current();
  const url=new URL(NOSANA_ISSUER+'/oauth/auth');
  for(const [key,value]of Object.entries({response_type:'code',client_id:config.clientId,redirect_uri:redirect.href,scope:'openid',state,nonce:randomBytes(32).toString('base64url'),code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'}))url.searchParams.set(key,value);
  const callback=await this.#host.openInferenceAuthorizationSession(caller,{providerId:'nosana',authorizationUrl:url.href,redirectUri:redirect.href,permissions:'Account identification only; no offline access, wallet signing, credit purchase or trading.'});
  await current();
  if(typeof callback!=='string'||callback.length>32768)fail('INFERENCE_ACCOUNT_APPROVAL_CANCELLED');
  let received;try{received=new URL(callback);}catch{fail('INFERENCE_ACCOUNT_APPROVAL_CANCELLED');}
  if(received.href.length>32768||received.origin!==redirect.origin||received.pathname!==redirect.pathname||received.username||received.password||received.hash||[...received.searchParams.keys()].some(k=>!['state','code','error','error_description','iss'].includes(k))||['state','code','error','iss'].some(k=>received.searchParams.getAll(k).length>1)||received.searchParams.get('state')!==state||received.searchParams.has('iss')&&received.searchParams.get('iss')!==NOSANA_ISSUER)fail('INFERENCE_ACCOUNT_CHALLENGE_INVALID');
  if(received.searchParams.has('error'))fail('INFERENCE_ACCOUNT_APPROVAL_CANCELLED');
  const code=received.searchParams.get('code');if(!token(code))fail('INFERENCE_ACCOUNT_CHALLENGE_INVALID');
  // Reserve before a single-use code exchange. An uncertain exchange is never
  // automatically replayed; durable reconciliation survives an app restart.
  const attempt=await reserve();
  try{
   await current();
   const response=await this.#request('/oauth/token',{body:new URLSearchParams({grant_type:'authorization_code',client_id:config.clientId,redirect_uri:redirect.href,code,code_verifier:verifier})});
   if(!token(response.access_token)||response.token_type?.toLowerCase()!=='bearer'||!Number.isSafeInteger(response.expires_in)||response.expires_in<=0||response.expires_in>86400||response.refresh_token!==undefined||response.scope!==undefined&&response.scope!=='openid')fail('INFERENCE_ACCOUNT_AUTHENTICATION_FAILED');
   const expiresAt=this.#clock()+response.expires_in*1000;
   // Never trust decoded id_token claims. Verify identity using the pinned
   // issuer's authenticated userinfo endpoint, without copying email/profile.
   let subject=null;try{const user=await this.#request('/oauth/userinfo',{accessToken:response.access_token});if(typeof user.sub==='string'&&user.sub.length>0&&user.sub.length<=256)subject=user.sub;}catch{}
   await save(attempt,{apiKey:response.access_token,kind:'inference-consumer',verified:subject!==null,metadata:{expiresAt,providerSubject:subject,oauthIssuer:NOSANA_ISSUER,clientId:config.clientId}});
   await current();
   return {expiresAt};
  }catch{await uncertain(attempt);fail('INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED');}
 }
}
