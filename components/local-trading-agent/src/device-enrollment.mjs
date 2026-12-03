import {requireAcceptedDeviceApprovalSigningProfile} from './treasury-jit-signing.mjs';
import {createHash,randomBytes,verify} from 'node:crypto';
import {canonical} from './I_Mortal-public-canonical.mjs';
import {verifiedTradingApprovalKey} from './trading-approval-key.mjs';
const domain='I-MORTAL:TRADING-DEVICE-ENROLLMENT:V1\n';
export const enrollmentMessage=challenge=>Buffer.from(domain+canonical(challenge));
// Trading possession proofs use a separately enrolled hardware approval key.
// The main registration key is never asked to sign or derive anything here.
export class DeviceTradingEnrollment {
 #host;#device;#store;#clock;#sessions=new Map();#epoch=Object.freeze({});#last=-1;#retired=false;
 constructor({nativeHost,ownerDeviceId,store,clock=Date.now}){if(!nativeHost?.verifiedOwner)throw new Error('NATIVE_DEVICE_PROOF_PROVIDER_REQUIRED');this.#host=nativeHost;this.#device=ownerDeviceId;this.#store=store;this.#clock=clock;}
 #current(epoch){if(this.#retired||epoch!==this.#epoch)throw Error('DEVICE_ENROLLMENT_REQUIRED');}
 #now(epoch){const now=this.#clock();this.#current(epoch);if(!Number.isSafeInteger(now)||now<0||now>Number.MAX_SAFE_INTEGER-300000||now<this.#last)throw Error('DEVICE_ENROLLMENT_REQUIRED');this.#last=now;return now;}
 async initialize(caller){
  requireAcceptedDeviceApprovalSigningProfile();
  const epoch=this.#epoch;
  this.#current(epoch);
  if(!caller?.accountId||!caller.agentId||!caller.sessionId||caller.ownerDeviceId!==this.#device)throw new Error('DEVICE_BOUND_NATIVE_SESSION_REQUIRED');
  if(typeof this.#host.proveTradingDevicePossession!=='function')throw Error('INDEPENDENT_APPROVAL_KEY_REQUIRED');
  const approval=await verifiedTradingApprovalKey(this.#host,caller),fingerprint=approval.keyFingerprint;
  this.#current(epoch);
  const cacheKey=createHash('sha256').update(canonical({accountId:caller.accountId,agentId:caller.agentId,sessionId:caller.sessionId,deviceId:this.#device,fingerprint})).digest('hex');
  const existing=this.#sessions.get(cacheKey),observedAt=this.#now(epoch);if(existing?.expiresAt>observedAt)return {...existing};
  const issuedAt=this.#now(epoch);
  const challenge={version:1,accountId:caller.accountId,agentId:caller.agentId,ownerDeviceId:this.#device,sessionHash:cacheKey,keyFingerprint:fingerprint,nonce:randomBytes(32).toString('base64url'),issuedAt,expiresAt:issuedAt+60000};
  const signature=await this.#host.proveTradingDevicePossession(this.#device,enrollmentMessage(challenge));
  this.#current(epoch);
  if(this.#now(epoch)>=challenge.expiresAt||!Buffer.isBuffer(signature)||signature.length!==64||!verify('sha256',enrollmentMessage(challenge),{key:approval.publicKey,dsaEncoding:'ieee-p1363'},signature))throw new Error('DEVICE_PROOF_OF_POSSESSION_FAILED');
  this.#current(epoch);
  // Re-read the registry after the native biometric/signing operation.
  const current=await verifiedTradingApprovalKey(this.#host,caller);
  this.#current(epoch);
  if(current.keyFingerprint!==fingerprint)throw new Error('REGISTERED_DEVICE_CHANGED');
  this.#store.registerTradingDevice(caller.accountId,this.#device,fingerprint);
  this.#current(epoch);
  await this.#host.prepareCredentialProtection?.({accountId:caller.accountId,ownerDeviceId:this.#device,keyFingerprint:fingerprint});
  this.#current(epoch);const now=this.#now(epoch);
  const result={ownerDeviceId:this.#device,deviceAuthenticated:true,paperReady:true,liveEnrollmentReady:true,liveAuthorized:false,expiresAt:now+300000};
  for(const[key,value]of this.#sessions)if(value.expiresAt<=now)this.#sessions.delete(key);
  if(this.#sessions.size>=100)this.#sessions.delete(this.#sessions.keys().next().value);
  this.#sessions.set(cacheKey,result);return {...result};
 }
 clear(){this.#epoch=Object.freeze({});this.#sessions.clear();}
 retire(){this.#retired=true;this.clear();}
}
