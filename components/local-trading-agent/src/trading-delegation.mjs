import {randomBytes,randomUUID} from 'node:crypto';
import {types} from 'node:util';
import {verifyMessage,getAddress} from 'ethers';
import {tradeExpiryAt,validTradeExpiry} from '../../account-authentication-host/wwwroot/trade-expiry.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
// I_Mortal process-local role marker. Authentication still requires the issuing
// manager's private entry and current grant verification; a brand is not approval.
const issuedSessionHandles=new WeakMap();
const retiredSessionEpochs=new WeakSet();
class I_MortalTradingSessionHandle {
 constructor(){Object.freeze(this);}
 toJSON(){throw Error('TRADING_SESSION_EXPORT_FORBIDDEN');}
}
Object.freeze(I_MortalTradingSessionHandle.prototype);
Object.freeze(I_MortalTradingSessionHandle);
export function validDelegatedSigner(value){
 try{
  if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return false;
  const entries=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(entries),required=['provider','agentId','keyAddress','keyRef'];
  if(keys.length!==required.length||keys.some(key=>typeof key!=='string'||!required.includes(key))||required.some(key=>!entries[key]?.enumerable||!Object.hasOwn(entries[key],'value')||typeof entries[key].value!=='string'||entries[key].value.length>160))return false;
  const {provider,agentId,keyAddress,keyRef}=Object.fromEntries(required.map(key=>[key,entries[key].value]));
  return provider==='1claw'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(agentId)&&getAddress(keyAddress)!=='0x0000000000000000000000000000000000000000'&&keyRef===`agents/${agentId}/chains/ethereum/private_key`;
 }catch{return false;}
}
export function validTradingDelegation(grant){return [2,3].includes(grant?.version)&&(grant.version!==3||(grant.authorizationProvider==='1claw'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(grant.authorizationRef??'')&&validTradeExpiry(grant.tradeExpiry)&&grant.expiresAt===tradeExpiryAt(grant.issuedAt,grant.tradeExpiry)))&&grant.authority==='trade-only'&&['paper','live'].includes(grant.mode)&&validDelegatedSigner(grant.delegatedSigner)&&(grant.mode==='paper'?grant.executionRef===undefined:typeof grant.executionRef==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(grant.executionRef));}
export function delegationSessionMessage(challenge){return Buffer.from('I-MORTAL:AGENT-TRADING-SESSION:V1\n'+canonical(challenge));}
// These credentials authorize only an existing user-approved trading grant.
// They are never passed to account login, registration or native owner APIs.
export class AgentDelegationSessions {
 #lookup;#verify;#clock;#pending=new Map();#sessions=new Map();#last=-1;#epoch=Object.freeze({});#retired=false;
 constructor({lookupGrant,verifyGrant,clock=Date.now}){this.#lookup=lookupGrant;this.#verify=verifyGrant;this.#clock=clock;}
 #now(){const now=this.#clock();if(!Number.isSafeInteger(now)||now<0||now>Number.MAX_SAFE_INTEGER-300000||now<this.#last)throw Error('TRADING_AUTHORIZATION_REQUIRED');this.#last=now;return now;}
 #fresh(grant){const now=this.#now();return Number.isSafeInteger(grant?.issuedAt)&&grant.issuedAt>=0&&Number.isSafeInteger(grant.expiresAt)&&grant.issuedAt<=now&&now<grant.expiresAt;}
 #current(epoch){if(this.#retired||epoch!==this.#epoch)throw Error('TRADING_AUTHORIZATION_REQUIRED');}
 async #grant(id,epoch,sessionId){
  if(typeof sessionId!=='string'||/^[A-Za-z0-9_.:-]{1,160}$/.exec(sessionId)?.[0]!==sessionId)throw Error('TRADING_AUTHORIZATION_REQUIRED');
  this.#current(epoch);
  if(typeof id!=='string'||!/^[A-Za-z0-9_.:-]{1,160}$/.test(id))throw Error('TRADING_AUTHORIZATION_REQUIRED');
  this.#now();this.#current(epoch);
  const value=await this.#lookup(id);this.#current(epoch);
  let grant;try{grant=I_MortalGrantSnapshot(value);}catch{throw Error('TRADING_AUTHORIZATION_REQUIRED');}this.#current(epoch);
  if(!validTradingDelegation(grant)||!this.#fresh(grant))throw Error('TRADING_AUTHORIZATION_REQUIRED');this.#current(epoch);
  const verified=await this.#verify(grant,sessionId);this.#current(epoch);
  if(verified!==true||!this.#fresh(grant))throw Error('TRADING_AUTHORIZATION_REQUIRED');this.#current(epoch);return grant;
 }
 async begin(grantId){
  const epoch=this.#epoch,sessionId=randomUUID(),grant=await this.#grant(grantId,epoch,sessionId);this.#current(epoch);
  const now=this.#now();this.#current(epoch);
  for(const[id,item]of this.#pending)if(item.expiresAt<=now)this.#pending.delete(id);
  if(this.#pending.size>=100)throw Error('TRADING_AUTHORIZATION_REQUIRED');
  const challenge={version:1,id:sessionId,grantId:grant.id,grantHash:digest(grant),accountId:grant.accountId,agentId:grant.agentId,ownerDeviceId:grant.ownerDeviceId,mode:grant.mode,exchangeId:grant.exchangeId,network:grant.network,signerAddress:getAddress(grant.delegatedSigner.keyAddress),nonce:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:Math.min(now+60000,grant.expiresAt)};
  const result={challengeId:challenge.id,messageHex:'0x'+delegationSessionMessage(challenge).toString('hex'),expiresAt:challenge.expiresAt,scope:'trade-only',mode:grant.mode};
  this.#current(epoch);this.#pending.set(challenge.id,challenge);return result;
 }
 async complete(challengeId,signature){
  const epoch=this.#epoch;
  const challenge=this.#pending.get(challengeId);this.#pending.delete(challengeId);
  if(!challenge||challenge.expiresAt<=this.#now()||typeof signature!=='string'||!/^0x[0-9a-f]{130}$/i.test(signature))throw Error('TRADING_AUTHORIZATION_REQUIRED');
  this.#current(epoch);const grant=await this.#grant(challenge.grantId,epoch,challenge.id);this.#current(epoch);
  if(challenge.expiresAt<=this.#now()||digest(grant)!==challenge.grantHash||getAddress(verifyMessage(delegationSessionMessage(challenge),signature))!==challenge.signerAddress)throw Error('TRADING_AUTHORIZATION_REQUIRED');
  const now=this.#now();if(now>=challenge.expiresAt||!this.#fresh(grant))throw Error('TRADING_AUTHORIZATION_REQUIRED');this.#current(epoch);
  for(const[token,item]of this.#sessions)if(item.expiresAt<=now)this.#sessions.delete(token);
  if(this.#sessions.size>=100)throw Error('TRADING_AUTHORIZATION_REQUIRED');
  const tradingSession=new I_MortalTradingSessionHandle(),expiresAt=Math.min(now+300000,grant.expiresAt);
  this.#current(epoch);
  this.#sessions.set(tradingSession,{sessionId:challenge.id,grantId:grant.id,grantHash:challenge.grantHash,expiresAt});
  issuedSessionHandles.set(tradingSession,epoch);
  return {tradingSession,expiresAt,scope:'trade-only',mode:grant.mode,appLoginAllowed:false};
 }
 async authenticate(token){
  const epoch=this.#epoch;
  const session=this.#sessions.get(token);
  if(!session||session.expiresAt<=this.#now()){this.#sessions.delete(token);throw Error('TRADING_AUTHORIZATION_REQUIRED');}
  this.#current(epoch);const grant=await this.#grant(session.grantId,epoch,session.sessionId);this.#current(epoch);
  if(session.expiresAt<=this.#now()||digest(grant)!==session.grantHash)throw Error('TRADING_AUTHORIZATION_REQUIRED');
  const result={caller:{accountId:grant.accountId,agentId:grant.agentId,ownerDeviceId:grant.ownerDeviceId,sessionId:session.sessionId,authentication:'trading-delegation',grantId:grant.id,signerAddress:getAddress(grant.delegatedSigner.keyAddress)},grant};
  result.caller=I_MortalTradingCaller(result.caller);Object.freeze(result);
  this.#current(epoch);if(this.#sessions.get(token)!==session)throw Error('TRADING_AUTHORIZATION_REQUIRED');return result;
 }
 clear(){retiredSessionEpochs.add(this.#epoch);this.#epoch=Object.freeze({});this.#pending.clear();this.#sessions.clear();}
 retire(){this.#retired=true;this.clear();}
}
// Legacy strings remain excluded from owner APIs but cannot authenticate in the
// private handle map. Never upgrade or deserialize an old bearer credential.
// Role classification only; the issuing manager still authenticates the exact
// current grant. Legacy string labels never become protected agent handles.
export function isProtectedTradingSession(value){
 const epoch=issuedSessionHandles.get(value);
 return epoch!==undefined&&!retiredSessionEpochs.has(epoch);
}
export const isTradingSession=value=>issuedSessionHandles.has(value)||typeof value==='string'&&value.startsWith('trade_');
import {I_MortalGrantSnapshot} from './grant-snapshot.mjs';
import {I_MortalTradingCaller} from './trading-caller.mjs';
