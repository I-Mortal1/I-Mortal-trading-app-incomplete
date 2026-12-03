import {I_MortalCredentialMetadata} from './I_Mortal-credential-metadata.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {verifiedTradingOwner,requireTradingOwnerRegistry} from './trading-approval-key.mjs';
import {validTradingDelegation} from './trading-delegation.mjs';
import {maximumTradeExpiry} from '../../account-authentication-host/wwwroot/trade-expiry.mjs';
import {verifyMessage,getAddress} from 'ethers';
import { canonical } from './storage.mjs';
import {verifyAgentSessionApproval} from './agent-session-approval.mjs';
import {I_MortalGrantSnapshot} from './grant-snapshot.mjs';
import {I_MortalTradingCaller} from './trading-caller.mjs';
export const grantMessage=grant=>{const {signature,...payload}=grant;return Buffer.from(`I-MORTAL:TRADING-GRANT:V${grant.version}\n`+canonical(payload));};
export class DeviceGrantAuthority {
 #registry;#store;#credentials;#clock;#last=-1;
 constructor({ownerRegistry,store,credentials,clock=Date.now,requireAgentSessionApproval=true}){try{ownerRegistry=requireTradingOwnerRegistry(ownerRegistry);}catch{throw Error('VERIFIED_OWNER_REGISTRY_REQUIRED');}if(typeof requireAgentSessionApproval!=='boolean')throw Error('AGENT_SESSION_BIOMETRIC_REQUIRED');this.#registry=ownerRegistry;this.#store=store;this.#credentials=pinGateway(credentials,['inspect'],'PROTECTED_CREDENTIAL_METADATA_REQUIRED');this.#clock=clock;}
 #current(grant,caller){
  const now=this.#clock();if(!Number.isSafeInteger(now)||now<0||now<this.#last)throw Error('INVALID_TRADING_TIME');this.#last=now;
  return typeof caller?.accountId==='string'&&!!caller.accountId&&typeof caller.agentId==='string'&&!!caller.agentId&&
   typeof caller.ownerDeviceId==='string'&&!!caller.ownerDeviceId&&typeof caller.sessionId==='string'&&!!caller.sessionId&&grant.accountId===caller.accountId&&
   grant.agentId===caller.agentId&&grant.ownerDeviceId===caller.ownerDeviceId&&
   Number.isSafeInteger(grant.issuedAt)&&grant.issuedAt>=0&&Number.isSafeInteger(grant.expiresAt)&&
   grant.issuedAt<=now&&now<grant.expiresAt&&grant.expiresAt<=maximumTradeExpiry(grant.issuedAt)&&!this.#store.isRevoked(grant.id);
 }
 async verifyGrant(grant,caller){
  try{
   grant=I_MortalGrantSnapshot(grant);
   // Permanent retirement: original device keys never authorize grant signatures.
   if(grant.version!==3)return false;
   caller=I_MortalTradingCaller(caller);
   if(!validTradingDelegation(grant)||!this.#current(grant,caller))return false;
   if(caller.authentication==='trading-delegation'&&(!validTradingDelegation(grant)||caller.grantId!==grant.id||caller.signerAddress?.toLowerCase()!==grant.delegatedSigner.keyAddress.toLowerCase()))return false;
   const owner=await verifiedTradingOwner(this.#registry,caller);
   if(!await verifyAgentSessionApproval(this.#registry,caller,grant))return false;
   if(typeof this.#registry.verifyOneClawTradingAuthorization!=='function'||await this.#registry.verifyOneClawTradingAuthorization(grant)!==true)return false;
   if(typeof grant.signature!=='string'||!/^0x[0-9a-f]{130}$/i.test(grant.signature)||getAddress(verifyMessage(grantMessage(grant),grant.signature))!==getAddress(grant.delegatedSigner.keyAddress))return false;
   const binding=I_MortalCredentialMetadata(await this.#credentials.invoke('inspect',grant.accountId,grant.credentialRef,grant.exchangeId),{accountId:grant.accountId,credentialRef:grant.credentialRef,exchangeId:grant.exchangeId,network:grant.network,ownerDeviceId:grant.ownerDeviceId,bindingHash:grant.bindingHash});
   if(!this.#current(grant,caller)||binding.bindingHash!==grant.bindingHash||binding.ownerDeviceId!==grant.ownerDeviceId||binding.network!==grant.network)return false;
   const latest=await verifiedTradingOwner(this.#registry,caller);
   if(latest.keyFingerprint!==owner.keyFingerprint)return false;
   if(await this.#registry.verifyOneClawTradingAuthorization(grant)!==true||!await verifyAgentSessionApproval(this.#registry,caller,grant))return false;
   this.#credentials.current();
   return this.#current(grant,caller)&&this.#store.bindGrant(grant);
  }catch{return false;}
 }
 async verifyExchangePermissions(_grant,adapter){return typeof adapter.verifyTradingPermissions==='function'&&await adapter.verifyTradingPermissions()===true;}
 revoke(grantId){return this.#store.revokeGrant(grantId);}
}
