// Native composition only. No enrollment, fee withdrawal, credentials or accepting
// default. Provider receipts must be independently verified by the protected host.
import {digest} from './storage.mjs';
import {tradeFeePolicy} from '../../account-authentication-host/wwwroot/trade-fee-policy.mjs';
export const cexBrokerPrograms=Object.freeze({
 binance:Object.freeze(['binance-caas']),coinbase:Object.freeze(['coinbase-advanced-developer']),
 bybit:Object.freeze(['bybit-api-broker','bybit-exchange-broker']),
 bitget:Object.freeze(['bitget-fd-broker','bitget-nd-broker']),
 kraken:Object.freeze(['kraken-api-partner','kraken-embed']),
 okx:Object.freeze(['okx-dma-broker','okx-fd-broker']),
 kucoin:Object.freeze(['kucoin-broker-pro','kucoin-exchange-broker']),
 lbank:Object.freeze([]),robinhood:Object.freeze([])
});
export const isCex=id=>Object.hasOwn(cexBrokerPrograms,id);
const pin=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&x!=='0'.repeat(64);
export class CexBrokerAuthorization {
 #backend;#clock;#last=-1;#leases=new WeakMap();
 constructor({backend,clock=Date.now}={}){this.#backend=backend;this.#clock=clock;}
 #now(){const n=this.#clock();if(!Number.isSafeInteger(n)||n<0||n<this.#last)throw Error('CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED');this.#last=n;return n;}
 #scope(g,c){
  if(!g||!c||!isCex(g.exchangeId)||g.accountId!==c.accountId||g.agentId!==c.agentId||!g.ownerDeviceId||c.ownerDeviceId&&c.ownerDeviceId!==g.ownerDeviceId||typeof g.credentialRef!=='string'||!g.credentialRef)throw Error('CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED');
  return {protocol:'imortal-cex-broker-v1',accountId:g.accountId,ownerDeviceId:g.ownerDeviceId,agentId:g.agentId,grantId:g.id,credentialRef:g.credentialRef,exchangeId:g.exchangeId,network:g.network,mode:'live',executionOrigin:'imortal-agent',policyVersion:tradeFeePolicy.version,policyDigest:tradeFeePolicy.policyDigest,revenueModel:'exchange-paid-broker-rebate',fixedPlatformFeeUnits:'0',additionalUserMarkupAllowed:false};
 }
 async #call(method,input){
  const backend = this.#backend;
  let operation;
  try {
   for (const name of ['authorize','prepareOrder','assertOrder','bindOrder','observeOrder']) {
    const endpoint = backend?.[name];
    if (typeof endpoint !== 'function') throw Error();
    if (name === method) operation = endpoint;
   }
  } catch {
   throw Error('PROTECTED_CEX_BROKER_SERVICES_REQUIRED');
  }
  let timer;try{return await Promise.race([Promise.resolve().then(()=>Reflect.apply(operation,backend,[structuredClone(input)])),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('CEX_BROKER_OUTCOME_UNCERTAIN')),15000);})]);}finally{clearTimeout(timer);}
 }
 async #authorization(g,c){
  const scope=this.#scope(g,c);
  if(!cexBrokerPrograms[g.exchangeId].length)throw Error('CEX_BROKER_PROGRAM_NOT_VERIFIED');
  const now=this.#now(),r=await this.#call('authorize',scope);
  if(!r||Object.keys(scope).some(k=>r[k]!==scope[k])||!cexBrokerPrograms[g.exchangeId].includes(r.program)||!pin(r.providerAuthorizationRef)||!pin(r.providerAccountRef)||!pin(r.feeScheduleDigest)||!pin(r.attributionRef)||r.accountControl!=='api-only-segregated'||r.manualOrderEntryBlocked!==true||r.ownerRevocationPreserved!==true||!Number.isSafeInteger(r.expiresAt)||!(now<r.expiresAt&&r.expiresAt<=g.expiresAt&&this.#now()<r.expiresAt))throw Error('CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED');
  // References are binding identifiers, not self-authenticating proof. Host must
  // verify provider approval, actual restrictions, attribution and current consent.
  return {...scope,program:r.program,providerAuthorizationRef:r.providerAuthorizationRef,providerAccountRef:r.providerAccountRef,feeScheduleDigest:r.feeScheduleDigest,attributionRef:r.attributionRef};
 }
 async check(g,c){await this.#authorization(g,c);}
 async reserve(g,c,intent){
  const scope=await this.#authorization(g,c),context={...scope,intent:structuredClone(intent)},contextDigest=digest(context),now=this.#now();
  // Prepares provider attribution; NEVER reserves 0.05 USDC or calls a collector.
  const r=await this.#call('prepareOrder',{...context,contextDigest});
  if(!r||!pin(r.orderAuthorizationRef)||r.contextDigest!==contextDigest||!Number.isSafeInteger(r.expiresAt)||!(now<r.expiresAt&&r.expiresAt<=Math.min(now+120000,g.expiresAt)&&this.#now()<r.expiresAt))throw Error('CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED');
  const {orderAuthorizationRef, expiresAt} = r;
  if (digest(await this.#authorization(g,c)) !== digest(scope) || this.#now() >= expiresAt)
   throw Error('CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED');
  const lease=Object.freeze({});this.#leases.set(lease,{scope,contextDigest,orderAuthorizationRef,expiresAt,stage:'prepared'});return lease;
 }
 async assertReserved(lease,g,c){
  const x=this.#leases.get(lease);
  if(!x||x.stage!=='prepared'||this.#now()>=x.expiresAt)throw Error('CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED');
  const scope=await this.#authorization(g,c);
  if(x.stage!=='prepared'||digest(x.scope)!==digest(scope)||this.#now()>=x.expiresAt)throw Error('CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED');
  const accepted=await this.#call('assertOrder',{...scope,contextDigest:x.contextDigest,orderAuthorizationRef:x.orderAuthorizationRef});
  if(accepted!==true||digest(await this.#authorization(g,c))!==digest(scope)
      ||x.stage!=='prepared'||this.#now()>=x.expiresAt)throw Error('CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED');
 }
 async submitted(lease,g,c,providerReference){
  const x=this.#leases.get(lease);
  if(!x||x.stage!=='prepared'||Object.entries(this.#scope(g,c)).some(([k,v])=>x.scope[k]!==v)||typeof providerReference!=='string'||!/^[A-Za-z0-9_.:-]{1,160}$/.test(providerReference))throw Error('CEX_BROKER_OUTCOME_UNCERTAIN');
  x.stage='binding';
  try {
   const scope = await this.#authorization(g,c);
   if (digest(scope) !== digest(x.scope) || this.#now() >= x.expiresAt) throw Error();
   const bound = await this.#call('bindOrder',{...scope,contextDigest:x.contextDigest,orderAuthorizationRef:x.orderAuthorizationRef,providerReference});
   if (bound !== true || digest(await this.#authorization(g,c)) !== digest(scope)
       || this.#now() >= x.expiresAt) throw Error();
   x.stage='submitted';
  } catch {
   throw Error('CEX_BROKER_OUTCOME_UNCERTAIN');
  }
 }
 async observe(g,c,order){
  // Provider statements determine rebates, currencies, fill eligibility and timing;
  // local completed-order counters never create broker revenue or user debits.
  try {
   const observation = structuredClone(order);
   const scope = await this.#authorization(g,c);
   const observed = await this.#call('observeOrder',{...scope,observation,observationIsProof:false,collectionRequested:false});
   if (observed !== true || digest(await this.#authorization(g,c)) !== digest(scope)) throw Error();
  } catch {
   throw Error('CEX_BROKER_RECONCILIATION_UNAVAILABLE');
  }
 }
}
