import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {providerConfiguration,requireProviderCallback} from './I_Mortal-provider-configuration.mjs';
import {requireProviderTransport} from './I_Mortal-provider-transport.mjs';
// Public reader exposes only status/quotes. The spending endpoint is called
// exclusively by the native, biometric-gated checkout coordinator.
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
export const BNKR_BASE_TOKEN='0x22af33fe49fd1fa80c7149773dde5890d3c76f3b';
export async function bankrClubRequest(credential,kind,plan,options={}){
 const {fetchImpl}=providerConfiguration(options,['fetchImpl']);
 const suffix='?yearly='+(plan==='yearly')+'&token='+BNKR_BASE_TOKEN;
 const paths={status:'/bankr-club/',wallet:'/wallet/me',quote:'/bankr-club/quote'+suffix,purchase:'/bankr-club/sign-up'+suffix};
 if(!Object.hasOwn(paths,kind)||['quote','purchase'].includes(kind)&&!['monthly','yearly'].includes(plan))throw Error('BANKR_CLUB_INVALID_REQUEST');
 requireProviderTransport(fetchImpl);
 try{
  const response=await fetchImpl('https://api.bankr.bot'+paths[kind],{method:'GET',headers:{Accept:'application/json','X-API-Key':credential},credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw Error();
  return await readBoundedResponseJson(response,{maximum:65536,timeoutMs:15000});
 }catch{throw Error(kind==='purchase'?'BANKR_CLUB_PAYMENT_UNCERTAIN':'BANKR_CLUB_UNAVAILABLE');}
}
const same=(a,b)=>['accountId','ownerDeviceId','agentId','sessionId'].every(k=>a?.[k]&&a[k]===b?.[k]);
export class BankrClubReader {
 #authenticate;#resolveCredential;#fetch;#clock;
 constructor(options={}){const {authenticate,resolveCredential,fetchImpl,clock=Date.now}=providerConfiguration(options,['authenticate', 'resolveCredential', 'fetchImpl', 'clock']);for(const callback of [authenticate,resolveCredential,clock])requireProviderCallback(callback);this.#authenticate=authenticate;this.#resolveCredential=resolveCredential;this.#fetch=fetchImpl;this.#clock=clock;}
 async read(session,request={}){
  request=providerConfiguration(request,['plan'],'BANKR_CLUB_INVALID_REQUEST');
  if(!request||Object.keys(request).some(k=>k!=='plan')||(request.plan!==undefined&&!['monthly','yearly'].includes(request.plan)))throw Error('BANKR_CLUB_INVALID_REQUEST');
  requireProviderTransport(this.#fetch);
  const caller=I_MortalCallerIdentity(await this.#authenticate(session)),credential=await this.#resolveCredential(caller);
  if(!same(caller,I_MortalCallerIdentity(await this.#authenticate(session))))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  const data=await bankrClubRequest(credential,request.plan?'quote':'status',request.plan,{fetchImpl:this.#fetch});
  if(!same(caller,I_MortalCallerIdentity(await this.#authenticate(session))))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  const common={canPurchase:false,paymentSource:'bankr-embedded-wallet',directWalletPaymentSupported:false,gatewayCreditsIncluded:false,chainId:8453};
  if(request.plan){
   if(data?.paymentTokenAddress?.toLowerCase()!==BNKR_BASE_TOKEN||data.tokenSymbol!=='BNKR'||data.isDirectTransfer!==true||data.yearly!==(request.plan==='yearly')||data.tokenDecimals!==18||typeof data.priceInToken!=='string'||!/^\d{1,40}(?:\.\d{1,18})?$/.test(data.priceInToken)||!/[1-9]/.test(data.priceInToken)||!Number.isFinite(data.usdPrice)||data.usdPrice<=0||data.usdPrice>10000||!Number.isSafeInteger(data.expiresAt)||data.expiresAt*1000<=this.#clock()||data.expiresAt*1000>this.#clock()+360000)throw Error('BANKR_CLUB_UNVERIFIED_QUOTE');
   return {...common,plan:request.plan,token:'BNKR',tokenAddress:BNKR_BASE_TOKEN,amount:data.priceInToken,usdPrice:data.usdPrice,quotedAt:this.#clock(),expiresAt:data.expiresAt*1000,source:'Bankr subscription API'};
  }
  if(typeof data?.hasBankrClub!=='boolean'||typeof data.active!=='boolean')throw Error('BANKR_CLUB_UNAVAILABLE');
  return {...common,hasMembership:data.hasBankrClub,autoRenew:data.active,...(['monthly','yearly'].includes(data.subscriptionType)?{plan:data.subscriptionType}:{})};
 }
}
