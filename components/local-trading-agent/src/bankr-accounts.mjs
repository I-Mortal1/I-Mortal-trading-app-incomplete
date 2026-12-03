import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {providerConfiguration,requireProviderCallback,requireProviderReference} from './I_Mortal-provider-configuration.mjs';
import {requireProviderTransport} from './I_Mortal-provider-transport.mjs';
import {randomUUID} from 'node:crypto';
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
const API='https://api.bankr.bot',PRIVY='https://auth.privy.io/api/v1/passwordless/',GATEWAY='https://llm.bankr.bot';
const same=(a,b)=>['accountId','agentId','ownerDeviceId','sessionId'].every(k=>a?.[k]&&a[k]===b?.[k]);
class ProviderError extends Error{constructor(code,mfa=false){super(code);this.mfa=mfa;}}
const permissions=Object.freeze({readOnly:true,walletApiEnabled:false,agentApiEnabled:false,tokenLaunchApiEnabled:false,llmGatewayEnabled:true});
// Protocol verified against published @bankr/cli 0.3.45. Tokens and issued keys
// stay native; public methods return only status, flow ID and MFA approval URL.
export class BankrAccountConnections{
 #auth;#storage;#fetch;#clock;#flows=new Map();#busy=new Set();
 constructor(options={}){const {authenticate,storage,fetchImpl,clock=Date.now}=providerConfiguration(options,['authenticate', 'storage', 'fetchImpl', 'clock']);for(const callback of [authenticate,clock])requireProviderCallback(callback);this.#auth=authenticate;this.#storage=storage;this.#fetch=fetchImpl;this.#clock=clock;}
 async #current(session,caller){if(!same(caller,I_MortalCallerIdentity(await this.#auth(session))))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
 async #json(session,caller,url,{method='GET',headers={},body}={}){
  requireProviderTransport(this.#fetch);
  await this.#current(session,caller);
  if(!url.startsWith(API+'/')&&!url.startsWith(PRIVY)&&!url.startsWith(GATEWAY+'/'))throw Error('BANKR_ACCOUNT_UNAVAILABLE');
  let response;try{response=await this.#fetch(url,{method,redirect:'error',credentials:'omit',signal:AbortSignal.timeout(20000),headers:{Accept:'application/json','Content-Type':'application/json',...headers},...(body===undefined?{}:{body:JSON.stringify(body)})});}catch{throw Error('BANKR_ACCOUNT_UNCERTAIN');}
  let data;try{data=await readBoundedResponseJson(response,{maximum:2000000,timeoutMs:20000});}catch{throw Error('BANKR_ACCOUNT_UNCERTAIN');}
  if(method==='GET')await this.#current(session,caller);
  if(!response.ok)throw new ProviderError(data?.code==='MFA_STEP_UP_REQUIRED'?'BANKR_MFA_REQUIRED':response.status===429?'BANKR_ACCOUNT_RATE_LIMITED':response.status===401||response.status===400||response.status===422?'BANKR_EMAIL_VERIFICATION_FAILED':'BANKR_ACCOUNT_UNAVAILABLE',data?.code==='MFA_STEP_UP_REQUIRED');
  return data;
 }
 async begin(session,request){
  request=providerConfiguration(request,['intent','email','consent'],'BANKR_ACCOUNT_CONSENT_REQUIRED');
  requireProviderTransport(this.#fetch);
  const caller=I_MortalCallerIdentity(await this.#auth(session));
  if(!request||Object.keys(request).some(k=>!['intent','email','consent'].includes(k))||!['connect','create'].includes(request.intent)||request.consent!==true||typeof request.email!=='string'||request.email.length>254||!/^\S+@[^\s@]+\.[^\s@]+$/.test(request.email))throw Error('BANKR_ACCOUNT_CONSENT_REQUIRED');
  const previous=await this.#storage.load(caller);if(previous)return this.status(session);
  const key=JSON.stringify([caller.accountId,caller.ownerDeviceId]);if(this.#busy.has(key))throw Error('ONBOARDING_ALREADY_ACTIVE');this.#busy.add(key);
  try{
   for(const [id,flow]of this.#flows)if(flow.expiresAt<=this.#clock())this.#flows.delete(id);
   if(this.#flows.size>=100)throw Error('BANKR_ACCOUNT_RATE_LIMITED');
   if([...this.#flows.values()].some(f=>same(f.caller,caller)&&f.expiresAt>this.#clock()))throw Error('ONBOARDING_ALREADY_ACTIVE');
   const config=await this.#json(session,caller,API+'/cli/config');
   if(!/^[A-Za-z0-9_-]{1,200}$/.test(config.privyAppId??'')||!/^[A-Za-z0-9_-]{1,200}$/.test(config.privyClientId??''))throw Error('BANKR_ACCOUNT_UNAVAILABLE');
   const email=request.email.trim();await this.#json(session,caller,PRIVY+'init',{method:'POST',headers:{'privy-app-id':config.privyAppId,'privy-client-id':config.privyClientId},body:{email,type:'email'}});
   if(!same(caller,I_MortalCallerIdentity(await this.#auth(session))))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   const id=randomUUID();this.#flows.set(id,{caller:{...caller},email,config,expiresAt:this.#clock()+300000,stage:'verify',attempts:0,keyName:'I-Mortal LLM '+randomUUID()});
   return {status:'email-code-required',flowId:id,connected:false};
  }finally{this.#busy.delete(key);}
 }
 async #flow(session,id){requireProviderReference(id,'BANKR_ACCOUNT_FLOW_EXPIRED');const caller=I_MortalCallerIdentity(await this.#auth(session)),flow=this.#flows.get(id);if(!flow||!same(caller,flow.caller)||flow.expiresAt<=this.#clock())throw Error('BANKR_ACCOUNT_FLOW_EXPIRED');return flow;}
 #headers(flow){return {'privy-id-token':flow.tokens.identityToken,'x-access-token':flow.tokens.accessToken};}
 async verify(session,request={}){const {flowId,code}=providerConfiguration(request,['flowId', 'code'],'BANKR_EMAIL_VERIFICATION_FAILED');
  requireProviderTransport(this.#fetch);
  const flow=await this.#flow(session,flowId);if(flow.stage!=='verify'||typeof code!=='string'||!/^\d{6}$/.test(code)||flow.attempts>=3)throw Error('BANKR_EMAIL_VERIFICATION_FAILED');
  if(this.#busy.has(flowId))throw Error('ONBOARDING_ALREADY_ACTIVE');this.#busy.add(flowId);flow.attempts++;
  try{
   const result=await this.#json(session,flow.caller,PRIVY+'authenticate',{method:'POST',headers:{'privy-app-id':flow.config.privyAppId,'privy-client-id':flow.config.privyClientId},body:{email:flow.email,code,mode:'login-or-sign-up'}});
   if(typeof result.identity_token!=='string'||typeof result.token!=='string'||result.identity_token.length>32768||result.token.length>32768)throw Error('BANKR_ACCOUNT_UNAVAILABLE');
   flow.tokens={identityToken:result.identity_token,accessToken:result.token};flow.stage='wallet';
   return await this.#finish(session,flowId,flow);
  }finally{this.#busy.delete(flowId);}
 }
 async resume(session,request={}){const {flowId}=providerConfiguration(request,['flowId'],'BANKR_ACCOUNT_FLOW_EXPIRED');
  requireProviderTransport(this.#fetch);
  const flow=await this.#flow(session,flowId);if(!flow.mfaToken)throw Error('BANKR_MFA_REQUIRED');
  if(this.#busy.has(flowId))throw Error('ONBOARDING_ALREADY_ACTIVE');this.#busy.add(flowId);
  try{const result=await this.#json(session,flow.caller,API+'/user/mfa/challenge/'+flow.mfaToken,{headers:this.#headers(flow)});if(result.status!=='verified')return {status:'mfa-required',connected:false,flowId,approvalUrl:'https://bankr.bot/mfa/confirm/'+flow.mfaToken};delete flow.mfaToken;return await this.#finish(session,flowId,flow);}finally{this.#busy.delete(flowId);}
 }
 async #finish(session,id,flow){
  try{
   if(!same(flow.caller,I_MortalCallerIdentity(await this.#auth(session))))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   if(flow.stage==='wallet'){const wallet=await this.#json(session,flow.caller,API+'/cli/generate-wallet',{method:'POST',headers:this.#headers(flow)});flow.needsTerms=wallet.hasAcceptedTerms!==true;flow.stage='terms';}
   if(flow.stage==='terms'){if(flow.needsTerms)await this.#json(session,flow.caller,API+'/user/accept-terms',{method:'POST',headers:this.#headers(flow)});flow.stage='key';}
   if(flow.stage==='key'){
    if(!same(flow.caller,I_MortalCallerIdentity(await this.#auth(session))))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
    if(!flow.reserved){await this.#storage.reserve(flow.caller,id);flow.reserved=true;}
    const issued=await this.#json(session,flow.caller,API+'/api-keys',{method:'POST',headers:this.#headers(flow),body:{name:flow.keyName,...permissions}});
    if(typeof issued.apiKey!=='string'||!/^bk_[A-Za-z0-9_-]{12,}$/.test(issued.apiKey))throw Error('BANKR_ACCOUNT_UNCERTAIN');
    const verified=Object.entries(permissions).every(([key,value])=>issued[key]===value);
    // Save the one-time key immediately even if the provider omitted scope echoes.
    // Unverified credentials remain blocked; never mint another key on retry.
    await this.#storage.save(flow.caller,id,{apiKey:issued.apiKey,verified});
    await this.#current(session,flow.caller);
    flow.stage='complete';this.#flows.delete(id);
    return {connected:verified,status:verified?'connected':'scope-verification-required',chatReady:false,message:verified?'Bankr account connected. LLM credits and model configuration are checked when messaging.':'Key stored securely; the provider must confirm LLM-only permissions before it can be used.'};
   }
   throw Error('BANKR_ACCOUNT_FLOW_EXPIRED');
  }catch(error){
   if(error instanceof ProviderError&&error.mfa){
    const challenge=await this.#json(session,flow.caller,API+'/user/mfa/challenge',{method:'POST',headers:this.#headers(flow),body:{context:'api-key:generate'}});
    if(!/^[A-Za-z0-9_-]{16,512}$/.test(challenge.token??''))throw Error('BANKR_MFA_REQUIRED');
    flow.mfaToken=challenge.token;return {status:'mfa-required',connected:false,flowId:id,approvalUrl:'https://bankr.bot/mfa/confirm/'+challenge.token};
   }
   // After any non-MFA write outcome, user retries must not replay wallet/key
   // creation with the same OTP or auto-mint a replacement key.
   if(flow.stage!=='verify')this.#flows.delete(id);
   throw error;
  }
 }
 async cancel(session,request={}){const {flowId}=providerConfiguration(request,['flowId'],'BANKR_ACCOUNT_FLOW_EXPIRED');const flow=await this.#flow(session,flowId);if(this.#busy.has(flowId))throw Error('ONBOARDING_ALREADY_ACTIVE');if(flow.reserved&&flow.mfaToken)await this.#storage.cancelReservation(flow.caller,flowId);this.#flows.delete(flowId);return {cancelled:true};}
 async status(session){const caller=I_MortalCallerIdentity(await this.#auth(session)),record=await this.#storage.load(caller);return {status:record?.status??'not-connected',connected:record?.status==='connected',chatReady:false,canTrade:false};}
}
