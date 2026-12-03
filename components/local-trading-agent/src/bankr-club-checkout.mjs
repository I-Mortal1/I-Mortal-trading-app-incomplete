import {requireAcceptedManualPaymentSigningProfile} from './treasury-jit-signing.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {providerConfiguration,requireProviderCallback,requireProviderReference} from './I_Mortal-provider-configuration.mjs';
import {requireProviderTransport} from './I_Mortal-provider-transport.mjs';
import {randomUUID,randomBytes,verify} from 'node:crypto';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {BankrClubReader,bankrClubRequest,BNKR_BASE_TOKEN} from './bankr-club.mjs';
import {BankrBaseReader} from './bankr-base-reader.mjs';
import {verifiedTradingApprovalKey} from './trading-approval-key.mjs';
const same=(a,b)=>['accountId','ownerDeviceId','agentId','sessionId'].every(k=>a?.[k]&&a[k]===b?.[k]);
const units=value=>{if(typeof value!=='string'||!/^\d{1,40}(?:\.\d{1,18})?$/.test(value))throw Error('BANKR_CLUB_UNVERIFIED_QUOTE');const[a,b='']=value.split('.');return BigInt(a+b.padEnd(18,'0'));};
// Deterministic API checkout, not a free-form Bankr agent tool. Funding delegates
// to the existing exact-transaction/1Claw coordinator, with fresh device proof.
export class BankrClubCheckout{
 #auth;#credential;#store;#host;#funding;#fetch;#clock;#chain;#reviews=new Map();#busy=new Set();
 constructor(options={}){const {authenticate,resolveCredential,storage,nativeHost,funding,fetchImpl,clock=Date.now,chainReader=new BankrBaseReader({fetchImpl})}=providerConfiguration(options,['authenticate', 'resolveCredential', 'storage', 'nativeHost', 'funding', 'fetchImpl', 'clock', 'chainReader']);for(const callback of [authenticate,resolveCredential,clock])requireProviderCallback(callback);this.#auth=authenticate;this.#credential=resolveCredential;this.#store=storage;this.#host=nativeHost;this.#funding=funding;this.#fetch=fetchImpl;this.#clock=clock;this.#chain=chainReader;}
 async #caller(session){const caller=I_MortalCallerIdentity(await this.#auth(session));if(!same(caller,caller))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');return caller;}
 async #current(session,caller){if(!same(caller,await this.#caller(session)))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');}
 async #api(session,caller,kind,plan,fingerprint){requireProviderTransport(this.#fetch);await this.#current(session,caller);const key=await this.#credential(caller);await this.#current(session,caller);if(fingerprint&&digest({key})!==fingerprint)throw Error('BANKR_CLUB_CHECKOUT_NOT_FOUND');const data=await bankrClubRequest(key,kind,plan,{fetchImpl:this.#fetch});await this.#current(session,caller);return data;}
 async #wallet(session,caller){const info=await this.#api(session,caller,'wallet'),wallets=info?.wallets?.filter(w=>w.chain==='evm');if(info.success!==true||wallets?.length!==1||!/^0x[0-9a-f]{40}$/i.test(wallets[0].address)||/^0x0{40}$/i.test(wallets[0].address))throw Error('BANKR_CLUB_UNAVAILABLE');return wallets[0].address.toLowerCase();}
 async #quote(session,plan){return new BankrClubReader({authenticate:s=>this.#caller(s),resolveCredential:this.#credential,fetchImpl:this.#fetch,clock:this.#clock}).read(session,{plan});}
 #row(caller,id){requireProviderReference(id,'BANKR_CLUB_CHECKOUT_NOT_FOUND');const row=this.#store.clubCheckout(caller,id);if(!row)throw Error('BANKR_CLUB_CHECKOUT_NOT_FOUND');return row;}
 #public(row){return row?{checkoutId:row.id,status:row.status,plan:row.plan,amount:row.amount,token:'BNKR',chainId:8453,bankrWallet:row.wallet,fundingReference:row.fundingReference??null,fundingSummary:row.fundingSummary,expiresAt:row.expiresAt,createdAt:row.createdAt,fundingSubmittedAt:row.fundingSubmittedAt??null,confirmedAt:row.confirmedAt??null,fundingConfirmed:!!row.fundingConfirmedAt,quote:row.quoteUsdPrice?{amount:row.amount,usdPrice:Number(row.quoteUsdPrice),plan:row.plan,quotedAt:row.quotedAt,expiresAt:row.quoteExpiresAt,source:'Bankr subscription API'}:null,canFund:false,canReview:row.status==='funded',gatewayCreditsIncluded:false}:null;}
 async #locked(id,fn){if(this.#busy.has(id))throw Error('BANKR_CLUB_CHECKOUT_ACTIVE');this.#busy.add(id);try{return await fn();}finally{this.#busy.delete(id);}}
 async prepare(session,request={}){const {plan}=providerConfiguration(request,['plan'],'BANKR_CLUB_INVALID_REQUEST');
  if(!['monthly','yearly'].includes(plan))throw Error('BANKR_CLUB_INVALID_REQUEST');if(this.#host.liveExecutionEnabled!==true)throw Error('LIVE_EXECUTION_DISABLED');requireProviderTransport(this.#fetch);const caller=await this.#caller(session);
  return this.#locked(caller.accountId+':'+caller.ownerDeviceId,async()=>{
   const previous=this.#store.activeClubCheckout(caller);if(previous)return this.#public(previous);
   if(!this.#host.chatTransactions||typeof this.#host.requestChatTransactionBiometric!=='function')throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');
   const membership=await this.#api(session,caller,'status');if(membership.hasBankrClub===true)throw Error('BANKR_CLUB_ALREADY_MEMBER');if(membership.hasBankrClub!==false)throw Error('BANKR_CLUB_UNAVAILABLE');
   const credentialFingerprint=digest({key:await this.#credential(caller)}),wallet=await this.#wallet(session,caller),quote=await this.#quote(session,plan);
   // Isolate the funded amount. Never silently spend a pre-existing BNKR balance.
   if(await this.#chain.balance(wallet)!=='0')throw Error('BANKR_CLUB_EMBEDDED_BALANCE_PRESENT');
   const intent={action:'send',network:'Base',asset:BNKR_BASE_TOKEN,amount:quote.amount,recipient:wallet};
   const funding=await this.#funding.prepare(session,intent);await this.#current(session,caller);
   const row={id:randomUUID(),credentialFingerprint,wallet,plan,quoteUsdPrice:String(quote.usdPrice),quotedAt:quote.quotedAt,quoteExpiresAt:quote.expiresAt,amount:quote.amount,amountUnits:units(quote.amount).toString(),fundingRequestId:funding.requestId,fundingSummary:funding.summary,fundingCaller:caller,expiresAt:Math.min(funding.expiresAt,quote.expiresAt),createdAt:this.#clock()};
   return this.#public(this.#store.createClubCheckout(caller,row));
  });
 }
 async fund(session,request={}){
  requireAcceptedManualPaymentSigningProfile();
  const {checkoutId}=providerConfiguration(request,['checkoutId'],'BANKR_CLUB_INVALID_REQUEST');
  requireProviderTransport(this.#fetch);requireProviderReference(checkoutId,'BANKR_CLUB_CHECKOUT_NOT_FOUND');
  const caller=await this.#caller(session);return this.#locked(checkoutId,async()=>{
   let row=this.#row(caller,checkoutId);if(row.status!=='prepared'||!same(caller,row.fundingCaller)||row.expiresAt<=this.#clock())throw Error('BANKR_CLUB_REVIEW_EXPIRED');
   if(digest({key:await this.#credential(caller)})!==row.credentialFingerprint||await this.#wallet(session,caller)!==row.wallet||await this.#chain.balance(row.wallet)!=='0')throw Error('BANKR_CLUB_EMBEDDED_BALANCE_PRESENT');
   await this.#current(session,caller);row=this.#store.updateClubCheckout(caller,row,'funding');
   try{
    const result=await this.#funding.execute(session,row.fundingRequestId);
    if(result.submitted!==true||!/^0x[0-9a-f]{64}$/i.test(result.reference))throw Error('CHAT_TRANSACTION_UNCERTAIN');
    row=this.#store.updateClubCheckout(caller,row,'funding-pending',{fundingReference:result.reference,fundingSubmittedAt:this.#clock()});return this.#public(row);
   }catch(error){this.#store.updateClubCheckout(caller,row,error.message==='CHAT_TRANSACTION_UNCERTAIN'?'uncertain':'not-submitted');throw error;}
  });
 }
 async status(session,request={}){const {checkoutId}=providerConfiguration(request,['checkoutId'],'BANKR_CLUB_INVALID_REQUEST');if(checkoutId!==undefined)requireProviderReference(checkoutId,'BANKR_CLUB_CHECKOUT_NOT_FOUND');
  const caller=await this.#caller(session);let row=checkoutId?this.#row(caller,checkoutId):this.#store.activeClubCheckout(caller);if(!row)return {checkout:null};
  if(row.status==='funding-pending')return this.#locked(row.id,async()=>{
   row=this.#row(caller,row.id);if(row.status==='funding-pending'&&await this.#chain.confirmedTransfer({reference:row.fundingReference,recipient:row.wallet,amountUnits:row.amountUnits})){await this.#current(session,caller);row=this.#store.updateClubCheckout(caller,row,'funded',{fundingConfirmedAt:this.#clock()});}
   return {checkout:this.#public(row)};
  });
  return {checkout:this.#public(row)};
 }
 async review(session,request={}){const {checkoutId}=providerConfiguration(request,['checkoutId'],'BANKR_CLUB_INVALID_REQUEST');
  requireProviderTransport(this.#fetch);requireProviderReference(checkoutId,'BANKR_CLUB_CHECKOUT_NOT_FOUND');
  const caller=await this.#caller(session);return this.#locked(checkoutId,async()=>{
   const row=this.#row(caller,checkoutId);if(row.status!=='funded')throw Error('BANKR_CLUB_FUNDING_REQUIRED');
   if(await this.#wallet(session,caller)!==row.wallet)throw Error('BANKR_CLUB_CHECKOUT_NOT_FOUND');
   const membership=await this.#api(session,caller,'status');if(membership.hasBankrClub!==false)throw Error('BANKR_CLUB_ALREADY_MEMBER');
   const quote=await this.#quote(session,row.plan),balance=await this.#chain.balance(row.wallet);
   if(units(quote.amount)>BigInt(row.amountUnits))throw Error('BANKR_CLUB_PRICE_INCREASED');
   if(balance!==row.amountUnits)throw Error('BANKR_CLUB_FUNDING_UNVERIFIED');
   await this.#current(session,caller);
   for(const[id,review]of this.#reviews)if(review.expiresAt<=this.#clock())this.#reviews.delete(id);
   if(this.#reviews.size>=100)throw Error('BANKR_CLUB_CHECKOUT_ACTIVE');
   const id=randomUUID(),expiresAt=Math.min(quote.expiresAt,this.#clock()+60000);
   const summary=`Buy ${row.plan} Bankr Club on Base, quoted at ${quote.amount} BNKR, authorizing at most the ${row.amount} BNKR funded for this checkout, from your Bankr wallet ${row.wallet}. Bankr auto-renews this subscription from that wallet until cancelled. LLM Gateway credits are not included. Any unused BNKR stays in Bankr custody.`;
   this.#reviews.set(id,{caller,rowId:row.id,quote,expiresAt,summary});
   return {reviewId:id,checkoutId:row.id,amount:quote.amount,plan:row.plan,summary,expiresAt,quote,requiresFreshBiometric:true,autoRenew:true};
  });
 }
 async pay(session,request={}){
  requireAcceptedManualPaymentSigningProfile();
  const {checkoutId,reviewId,consent}=providerConfiguration(request,['checkoutId', 'reviewId', 'consent'],'BANKR_CLUB_INVALID_REQUEST');
  if(consent!==true)throw Error('BANKR_CLUB_CONSENT_REQUIRED');if(this.#host.liveExecutionEnabled!==true)throw Error('LIVE_EXECUTION_DISABLED');requireProviderTransport(this.#fetch);requireProviderReference(checkoutId,'BANKR_CLUB_CHECKOUT_NOT_FOUND');requireProviderReference(reviewId,'BANKR_CLUB_REVIEW_EXPIRED');const caller=await this.#caller(session);
  return this.#locked(checkoutId,async()=>{
   const review=this.#reviews.get(reviewId);this.#reviews.delete(reviewId);
   if(!review||review.rowId!==checkoutId||!same(caller,review.caller)||review.expiresAt<=this.#clock())throw Error('BANKR_CLUB_REVIEW_EXPIRED');
   let row=this.#row(caller,checkoutId);if(row.status!=='funded')throw Error('BANKR_CLUB_FUNDING_REQUIRED');
   const owner=await verifiedTradingApprovalKey(this.#host,caller);
   const challenge={version:1,purpose:'imortal-bankr-club-subscription',checkoutId,reviewId,accountId:caller.accountId,ownerDeviceId:caller.ownerDeviceId,agentId:caller.agentId,sessionId:caller.sessionId,planDigest:digest({wallet:row.wallet,token:BNKR_BASE_TOKEN,chainId:8453,amount:review.quote.amount,maximumAmount:row.amount,plan:row.plan,autoRenew:true}),nonce:randomBytes(32).toString('base64url'),expiresAt:review.expiresAt};
   const bytes=Buffer.from(canonical(challenge)),proof=await this.#host.requestChatTransactionBiometric({caller:Object.freeze({...caller}),challenge:bytes,summary:review.summary,modality:owner.biometricModality,approvalKeyFingerprint:owner.keyFingerprint,ownerKeyUseAllowed:false});
   if(!Buffer.isBuffer(proof)||proof.length!==64||!verify('sha256',bytes,{key:owner.publicKey,dsaEncoding:'ieee-p1363'},proof))throw Error('CHAT_BIOMETRIC_REQUIRED');
   await this.#current(session,caller);
   const fresh=await this.#quote(session,row.plan);if(fresh.amount!==review.quote.amount||this.#clock()>=review.expiresAt)throw Error('BANKR_CLUB_REVIEW_EXPIRED');
   if(await this.#wallet(session,caller)!==row.wallet||await this.#chain.balance(row.wallet)!==row.amountUnits)throw Error('BANKR_CLUB_FUNDING_UNVERIFIED');
   if((await this.#api(session,caller,'status')).hasBankrClub!==false)throw Error('BANKR_CLUB_ALREADY_MEMBER');
   const latest=await verifiedTradingApprovalKey(this.#host,caller);
   if(latest.keyFingerprint!==owner.keyFingerprint||latest.biometricModality!==owner.biometricModality||!verify('sha256',bytes,{key:latest.publicKey,dsaEncoding:'ieee-p1363'},proof)||this.#clock()>=review.expiresAt)throw Error('CHAT_BIOMETRIC_REQUIRED');
   await this.#current(session,caller);
   // Durable CAS consumes approval BEFORE the side-effecting GET. Never retry it.
   row=this.#store.updateClubCheckout(caller,row,'purchasing',{subscriptionAmount:review.quote.amount,purchaseStartedAt:this.#clock()});
   try{
    const result=await this.#api(session,caller,'purchase',row.plan,row.credentialFingerprint);if(result.success!==true)throw Error('BANKR_CLUB_PAYMENT_UNCERTAIN');
    const membership=await this.#api(session,caller,'status');if(membership.hasBankrClub!==true||membership.subscriptionType!==row.plan)throw Error('BANKR_CLUB_PAYMENT_UNCERTAIN');
    row=this.#store.updateClubCheckout(caller,row,'confirmed',{confirmedAt:this.#clock()});return this.#public(row);
   }catch{this.#store.updateClubCheckout(caller,row,'uncertain');throw Error('BANKR_CLUB_PAYMENT_UNCERTAIN');}
  });
 }
 async cancel(session,request={}){const {checkoutId}=providerConfiguration(request,['checkoutId'],'BANKR_CLUB_INVALID_REQUEST');requireProviderReference(checkoutId,'BANKR_CLUB_CHECKOUT_NOT_FOUND');const caller=await this.#caller(session);return this.#locked(checkoutId,async()=>{const row=this.#row(caller,checkoutId);if(!['prepared','not-submitted'].includes(row.status))throw Error('BANKR_CLUB_CHECKOUT_ACTIVE');return this.#public(this.#store.updateClubCheckout(caller,row,'cancelled'));});}
 async history(session){const caller=await this.#caller(session);return {checkouts:this.#store.clubHistory(caller).map(row=>this.#public(row))};}
}
