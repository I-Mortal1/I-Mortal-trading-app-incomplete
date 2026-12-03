// Trusted native composition only. No browser booleans, funding inference,
// unverified balance-as-escrow, key APIs, HTTP endpoint or approving defaults.
// Agent runtime only. Backend must independently verify the protected I-Mortal
// agent grant and order provenance; an origin label alone is never proof.
// Backend must prove current encrypted registration consent, bounded fee grant,
// ACTUAL reserved fee funds, independent checkpoint and TEE authorization.
// CEX routes use separate broker authorization with zero fixed fee.
// Hyperliquid cannot use this fixed-fee collector.
import {CexBrokerAuthorization,isCex} from './cex-broker-authorization.mjs';
import {digest as hash} from './storage.mjs';
import {tradeFeePolicy} from '../../account-authentication-host/wwwroot/trade-fee-policy.mjs';
const clone=x=>structuredClone(x);
export class PlatformTradeFeeGate {
 #broker;#backend;#clock;#last=-1;#leases=new WeakMap();
 constructor({backend,brokerBackend,clock=Date.now}={}){this.#backend=backend;this.#clock=clock;this.#broker=new CexBrokerAuthorization({backend:brokerBackend,clock});}
 #now(){const n=this.#clock();if(!Number.isSafeInteger(n)||n<0||n<this.#last)throw Error('FEE_TRUSTED_TIME_REQUIRED');this.#last=n;return n;}
 #scope(grant,caller){
  if(isCex(grant?.exchangeId))throw Error('CEX_FIXED_PLATFORM_FEE_FORBIDDEN');
  if(grant?.exchangeId==='hyperliquid')throw Error('HYPERLIQUID_BUILDER_FEE_POLICY_REQUIRED');
  if(!grant||!caller||grant.accountId!==caller.accountId||grant.agentId!==caller.agentId||!grant.ownerDeviceId||caller.ownerDeviceId&&caller.ownerDeviceId!==grant.ownerDeviceId)throw Error('FEE_AUTHENTICATED_SCOPE_REQUIRED');
  return {accountId:grant.accountId,ownerDeviceId:grant.ownerDeviceId,agentId:grant.agentId,grantId:grant.id,exchangeId:grant.exchangeId,network:grant.network,mode:'live',executionOrigin:'imortal-agent',policyVersion:tradeFeePolicy.version,policyDigest:tradeFeePolicy.policyDigest,chainId:8453,feeSource:'wallet-base-usdc',asset:tradeFeePolicy.asset,grossUnits:'50000'};
 }
 async #call(method,input){
  let timer;
  try{return await Promise.race([Promise.resolve().then(()=>this.#backend[method](clone(input))),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('FEE_SERVICE_OUTCOME_UNCERTAIN')),15000);})]);}
  finally{clearTimeout(timer);}
 }
 #ready(){if(!this.#backend||['authorize','reserve','assertReserved','bindOrder','observeOrder'].some(k=>typeof this.#backend[k]!=='function'))throw Error('PROTECTED_PLATFORM_FEE_SERVICES_REQUIRED');}
 async check(grant,caller){
  if(grant.mode!=='paper'&&isCex(grant.exchangeId))return this.#broker.check(grant,caller);
  if(grant.mode==='paper')return;
  const scope=this.#scope(grant,caller),now=this.#now();this.#ready();
  const r=await this.#call('authorize',scope);
  if(!r||Object.keys(scope).some(k=>r[k]!==scope[k])||!Number.isSafeInteger(r.expiresAt)||!(now<r.expiresAt&&this.#now()<r.expiresAt))throw Error('CURRENT_REGISTRATION_CONSENT_AND_FEE_GRANT_REQUIRED');
 }
 async reserve(grant,caller,intent){
  if(grant.mode!=='paper'&&isCex(grant.exchangeId))return this.#broker.reserve(grant,caller,intent);
  if(grant.mode==='paper')return null;
  await this.check(grant,caller);const scope=this.#scope(grant,caller),now=this.#now();
  const context={...scope,intent:clone(intent)},contextDigest=hash(context),r=await this.#call('reserve',{...context,contextDigest});
  if(!r||!/^[a-f0-9]{64}$/.test(r.reservationRef??'')||r.contextDigest!==contextDigest||!Number.isSafeInteger(r.expiresAt)||!(now<r.expiresAt&&r.expiresAt<=Math.min(now+120000,grant.expiresAt)&&this.#now()<r.expiresAt))throw Error('PROTECTED_BASE_USDC_RESERVATION_REQUIRED');
  const lease=Object.freeze({});this.#leases.set(lease,{scope,contextDigest,reservationRef:r.reservationRef,expiresAt:r.expiresAt,stage:'reserved'});return lease;
 }
 async assertReserved(lease,grant,caller){
  if(grant.mode!=='paper'&&isCex(grant.exchangeId))return this.#broker.assertReserved(lease,grant,caller);
  if(grant.mode==='paper'){if(lease!==null)throw Error('FEE_SCOPE_MISMATCH');return;}
  const x=this.#leases.get(lease);if(!x||x.stage!=='reserved'||hash(x.scope)!==hash(this.#scope(grant,caller))||this.#now()>=x.expiresAt)throw Error('FEE_RESERVATION_NOT_CURRENT');
  await this.check(grant,caller);
  if(await this.#call('assertReserved',{...x.scope,contextDigest:x.contextDigest,reservationRef:x.reservationRef})!==true||this.#now()>=x.expiresAt)throw Error('FEE_RESERVATION_NOT_CURRENT');
 }
 async submitted(lease,grant,caller,providerReference){
  if(grant.mode!=='paper'&&isCex(grant.exchangeId))return this.#broker.submitted(lease,grant,caller,providerReference);
  if(grant.mode==='paper')return;
  const x=this.#leases.get(lease);
  if(!x||x.stage!=='reserved'||hash(x.scope)!==hash(this.#scope(grant,caller))||typeof providerReference!=='string'||!/^[A-Za-z0-9_.:-]{1,160}$/.test(providerReference))throw Error('FEE_ORDER_BINDING_UNCERTAIN');
  // Mark consumed BEFORE external binding. Unknown outcomes retain reservations;
  // a replay cannot bind them to a different provider order. No automatic retry.
  x.stage='binding';
  if(await this.#call('bindOrder',{...x.scope,contextDigest:x.contextDigest,reservationRef:x.reservationRef,providerReference})!==true)throw Error('FEE_ORDER_BINDING_UNCERTAIN');
  x.stage='submitted';
 }
 async observe(grant,caller,order){
  if(grant.mode!=='paper'&&isCex(grant.exchangeId))return this.#broker.observe(grant,caller,order);
  if(grant.mode==='paper')return;
  this.#ready();const scope=this.#scope(grant,caller);
  // This is a HINT, never fill proof or a collection request. Backend must fetch
  // and verify canonical authenticated final execution/finality independently.
  if(await this.#call('observeOrder',{...scope,observation:clone(order),observationIsProof:false})!==true)throw Error('FEE_RECONCILIATION_UNAVAILABLE');
 }
}
