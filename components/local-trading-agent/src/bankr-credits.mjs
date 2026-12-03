import {requireAcceptedManualPaymentSigningProfile} from './treasury-jit-signing.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {providerConfiguration,requireProviderCallback,requireProviderReference} from './I_Mortal-provider-configuration.mjs';
import {requireProviderTransport} from './I_Mortal-provider-transport.mjs';
import {randomUUID,randomBytes,verify} from 'node:crypto';
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {verifiedTradingApprovalKey} from './trading-approval-key.mjs';
import {validDelegatedSigner} from './trading-delegation.mjs';
export const CREDIT_USDC='0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const same=(a,b)=>['accountId','ownerDeviceId','agentId','sessionId'].every(k=>a?.[k]&&a[k]===b[k]);
const money=value=>typeof value==='number'&&Number.isFinite(value)&&value>=0&&value<=1e12;
const amount=value=>{if(typeof value!=='string'||!/^\d{1,4}(?:\.\d{1,2})?$/.test(value)||Number(value)<1||Number(value)>1000)throw Error('BANKR_CREDIT_INVALID_REQUEST');return Number(value).toFixed(2);};
export class BankrCredits{
 #auth;#credential;#store;#host;#fetch;#clock;
 constructor(options={}){const {authenticate,resolveCredential,storage,nativeHost,fetchImpl,clock=Date.now}=providerConfiguration(options,['authenticate', 'resolveCredential', 'storage', 'nativeHost', 'fetchImpl', 'clock']);for(const callback of [authenticate,resolveCredential,clock])requireProviderCallback(callback);this.#auth=authenticate;this.#credential=resolveCredential;this.#store=storage;this.#host=nativeHost;this.#fetch=fetchImpl;this.#clock=clock;}
 async #caller(session){const caller=I_MortalCallerIdentity(await this.#auth(session));if(!same(caller,caller))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');return caller;}
 async #current(session,caller){if(!same(caller,await this.#caller(session)))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
 async #request(session,caller,key,path,body){
  requireProviderTransport(this.#fetch);
  await this.#current(session,caller);
  const url=path==='/v1/credits'?'https://llm.bankr.bot/v1/credits':'https://api.bankr.bot'+path;
  let response;try{response=await this.#fetch(url,{method:body?'POST':'GET',headers:{'X-API-Key':key,Accept:'application/json',...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{}),credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(body?60000:15000)});}catch{throw Error(body?'BANKR_CREDIT_TOPUP_UNCERTAIN':'BANKR_CREDITS_UNAVAILABLE');}
  if(!response.ok){void Promise.resolve().then(()=>response.body?.cancel()).catch(()=>{});throw Error(body?([400,401,402,403,422].includes(response.status)?'BANKR_CREDIT_TOPUP_REJECTED':'BANKR_CREDIT_TOPUP_UNCERTAIN'):'BANKR_CREDITS_UNAVAILABLE');}
  let data;try{data=await readBoundedResponseJson(response,{maximum:32768,timeoutMs:body?30000:15000});}catch{throw Error(body?'BANKR_CREDIT_TOPUP_UNCERTAIN':'BANKR_CREDITS_UNAVAILABLE');}
  await this.#current(session,caller);return data;
 }
 // Public availability only. The payment method independently denies its missing profile.
 #ready(){return false;}
 #public(row){if(!row)return null;return {topupId:row.id,status:row.status,amountUsd:row.amountUsd,chain:'base',chainId:8453,token:'USDC',wallet:row.wallet,expiresAt:row.expiresAt,createdAt:row.createdAt,reference:row.reference??null,creditsGranted:row.creditsGranted??null,canPay:this.#ready()&&row.status==='reviewed'&&row.expiresAt>this.#clock(),summary:'Review $'+row.amountUsd+' of LLM credits. In-app payments are unavailable until the independent device/HSM signing route is verified. Club membership is separate; no automatic top-ups are enabled.'};}
 async status(session){requireProviderTransport(this.#fetch);const caller=await this.#caller(session),key=await this.#credential(caller),data=await this.#request(session,caller,key,'/v1/credits');await this.#current(session,caller);
  if(!money(data.balanceUsd)||!money(data.effectiveBalanceUsd)||data.effectiveBalanceUsd>data.balanceUsd)throw Error('BANKR_CREDITS_UNAVAILABLE');
  const budget=data.dailyBudget;let dailyBudget=null;if(budget){if(![budget.limitUsd,budget.spentUsd,budget.remainingUsd].every(money)||typeof budget.exceeded!=='boolean')throw Error('BANKR_CREDITS_UNAVAILABLE');dailyBudget={limitUsd:budget.limitUsd,spentUsd:budget.spentUsd,remainingUsd:budget.remainingUsd,exceeded:budget.exceeded};}
  return {balanceUsd:data.balanceUsd,effectiveBalanceUsd:data.effectiveBalanceUsd,dailyBudget,observedAt:this.#clock(),liveTopupEnabled:this.#ready(),active:this.#public(this.#store.activeCreditTopup(caller)),history:this.#store.creditHistory(caller).map(r=>this.#public(r))};
 }
 async history(session){const caller=await this.#caller(session);return {topups:this.#store.creditHistory(caller).map(row=>this.#public(row))};}
 async review(session,request={}){const {amountUsd}=providerConfiguration(request,['amountUsd'],'BANKR_CREDIT_INVALID_REQUEST');requireProviderTransport(this.#fetch);const dollars=amount(amountUsd),caller=await this.#caller(session),old=this.#store.activeCreditTopup(caller);if(old){if(old.status!=='reviewed')throw Error('BANKR_CREDIT_TOPUP_ACTIVE');this.#store.updateCreditTopup(caller,old,'cancelled');}
  const key=await this.#credential(caller),data=await this.#request(session,caller,key,'/wallet/me'),wallets=data?.wallets?.filter(w=>w.chain==='evm');await this.#current(session,caller);
  if(data.success!==true||wallets?.length!==1||!/^0x[0-9a-f]{40}$/i.test(wallets[0].address)||/^0x0{40}$/i.test(wallets[0].address))throw Error('BANKR_CREDITS_UNAVAILABLE');
  const row=this.#store.createCreditTopup(caller,{id:randomUUID(),amountUsd:dollars,wallet:wallets[0].address.toLowerCase(),fingerprint:digest({key}),caller,createdAt:this.#clock(),expiresAt:this.#clock()+60000});return this.#public(row);
 }
 async pay(session,request={}){
  requireAcceptedManualPaymentSigningProfile();
  const {topupId,consent}=providerConfiguration(request,['topupId', 'consent'],'BANKR_CREDIT_INVALID_REQUEST');
  if(consent!==true)throw Error('BANKR_CREDIT_CONSENT_REQUIRED');if(this.#host.liveExecutionEnabled!==true)throw Error('LIVE_EXECUTION_DISABLED');if(!this.#ready())throw Error('BANKR_CREDIT_TOPUP_NOT_CONFIGURED');requireProviderTransport(this.#fetch);requireProviderReference(topupId,'BANKR_CREDIT_REVIEW_EXPIRED');
  const caller=await this.#caller(session);let row=this.#store.creditTopup(caller,topupId);if(!row||row.status!=='reviewed'||row.expiresAt<=this.#clock()||!same(caller,row.caller))throw Error('BANKR_CREDIT_REVIEW_EXPIRED');
  const key=await this.#credential(caller);if(digest({key})!==row.fingerprint)throw Error('BANKR_CONFIGURATION_REQUIRED');const signer=await this.#host.resolveConnectedTradingSigner?.(caller);if(!validDelegatedSigner(signer))throw Error('CHAT_CONNECTIONS_REQUIRED');
  const approval=await verifiedTradingApprovalKey(this.#host,caller),challenge={version:1,purpose:'imortal-bankr-llm-topup',topupId,amountUsd:row.amountUsd,wallet:row.wallet,chainId:8453,sourceToken:CREDIT_USDC,caller,signerDigest:digest(signer),expiresAt:row.expiresAt,nonce:randomBytes(32).toString('base64url')},bytes=Buffer.from(canonical(challenge));
  const proof=await this.#host.requestChatTransactionBiometric({caller:Object.freeze({...caller}),challenge:bytes,summary:this.#public(row).summary,modality:approval.biometricModality,approvalKeyFingerprint:approval.keyFingerprint,ownerKeyUseAllowed:false});
  await this.#current(session,caller);const latest=await verifiedTradingApprovalKey(this.#host,caller),currentSigner=await this.#host.resolveConnectedTradingSigner?.(caller);
  if(!Buffer.isBuffer(proof)||proof.length!==64||latest.keyFingerprint!==approval.keyFingerprint||!verify('sha256',bytes,{key:latest.publicKey,dsaEncoding:'ieee-p1363'},proof)||row.expiresAt<=this.#clock()||!validDelegatedSigner(currentSigner)||digest(currentSigner)!==digest(signer))throw Error('CHAT_BIOMETRIC_REQUIRED');
  const currentKey=await this.#credential(caller);if(digest({key:currentKey})!==row.fingerprint)throw Error('BANKR_CONFIGURATION_REQUIRED');const walletCheck=await this.#request(session,caller,currentKey,'/wallet/me');if(walletCheck.success!==true||walletCheck.wallets?.filter(w=>w.chain==='evm').length!==1||walletCheck.wallets.find(w=>w.chain==='evm').address?.toLowerCase()!==row.wallet)throw Error('BANKR_CREDIT_REVIEW_EXPIRED');await this.#current(session,caller);if(row.expiresAt<=this.#clock())throw Error('BANKR_CREDIT_REVIEW_EXPIRED');
  // Consume durably before POST. No retries, including after process restart.
  row=this.#store.updateCreditTopup(caller,row,'submitting');
  try{const result=await this.#request(session,caller,currentKey,'/llm/credits/topup',{amountUsd:Number(row.amountUsd),chain:'base',sourceToken:CREDIT_USDC});await this.#current(session,caller);
   if(result.creditsGranted!==Number(row.amountUsd)||!money(result.newBalance)||(result.txHash!==undefined&&!/^0x[0-9a-f]{64}$/i.test(result.txHash)))throw Error('BANKR_CREDIT_TOPUP_UNCERTAIN');
   return this.#public(this.#store.updateCreditTopup(caller,row,'confirmed',{creditsGranted:result.creditsGranted.toFixed(2),reference:result.txHash??null}));
  }catch(error){this.#store.updateCreditTopup(caller,row,error.message==='BANKR_CREDIT_TOPUP_REJECTED'?'rejected':'uncertain');throw error;}
 }
}
