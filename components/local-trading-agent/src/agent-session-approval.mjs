import {requireAcceptedDeviceApprovalSigningProfile} from './treasury-jit-signing.mjs';
import {randomBytes,verify} from 'node:crypto';
import {canonical} from './I_Mortal-public-canonical.mjs';
import {verifiedTradingApprovalKey} from './trading-approval-key.mjs';
// Preserve provider casing and HIP-3 namespaces. Never fold symbols into IDs;
// the selected pool/instrument reference is independently resolved by native UI.
import {validTradingMarket} from './I_Mortal-trading-market-shape.mjs';
export {validTradingMarket} from './I_Mortal-trading-market-shape.mjs';
export function agentSessionApprovalMessage(grant){
 const {signature,deviceApproval,...scope}=grant;
 const {signature:proof,...approval}=deviceApproval??{};
 return Buffer.from('I-MORTAL:AGENT-PERIOD-APPROVAL:V1\n'+canonical({scope,approval}));
}
export async function approveAgentSession(options){
 requireAcceptedDeviceApprovalSigningProfile();
 const {platform,caller,session,grant,clock=Date.now}=options;
 if(typeof platform.requestAgentSessionBiometric!=='function')throw Error('AGENT_SESSION_BIOMETRIC_REQUIRED');
 const key=await verifiedTradingApprovalKey(platform,caller);
 const issuedAt=grant.issuedAt,expiresAt=Math.min(issuedAt+60000,grant.expiresAt);
 if(!Number.isSafeInteger(issuedAt)||clock()<issuedAt||clock()>=expiresAt)throw Error('AGENT_SESSION_BIOMETRIC_REQUIRED');
 grant.deviceApproval={version:1,issuedAt,expiresAt,nonce:randomBytes(32).toString('base64url'),modality:key.biometricModality};
 const message=agentSessionApprovalMessage(grant);
 const proof=await platform.requestAgentSessionBiometric({caller:Object.freeze({...caller}),challenge:Buffer.from(message),
  summary:`${grant.exchangeId} · ${grant.network} · ${grant.market} · ${grant.mode} · until ${new Date(grant.expiresAt).toISOString()} · Limits: ${JSON.stringify(Object.fromEntries(['maxAmount','maxNotional','maxTotalNotional','maxInputUnits','maxTotalInputUnits','maxSlippageBps','wallet','chainId','tokenIn','tokenOut'].filter(k=>grant[k]!==undefined).map(k=>[k,grant[k]])))}`,
  grant:structuredClone(grant),modality:key.biometricModality,approvalKeyFingerprint:key.keyFingerprint,ownerKeyUseAllowed:false});
 if(clock()<issuedAt||clock()>=expiresAt||!Buffer.isBuffer(proof)||proof.length!==64||!verify('sha256',message,{key:key.publicKey,dsaEncoding:'ieee-p1363'},proof))throw Error('AGENT_SESSION_BIOMETRIC_REQUIRED');
 const current=await platform.authenticateCaller(session);
 if(!current||['accountId','agentId','ownerDeviceId','sessionId'].some(k=>caller[k]!==current[k]))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
 grant.deviceApproval.signature=proof.toString('base64url');
 return grant;
}
// Verify the initial proof on each grant use; do not prompt for every order.
// Its short challenge window is checked at creation; the grant itself expires
// at the approved period and remains subject to revocation and spending limits.
export async function verifyAgentSessionApproval(platform,caller,grant){
 try{
  const p=grant.deviceApproval;
  if(!validTradingMarket(grant.market)||p?.version!==1||p.issuedAt!==grant.issuedAt||!Number.isSafeInteger(p.expiresAt)||p.expiresAt<=p.issuedAt||p.expiresAt>Math.min(p.issuedAt+60000,grant.expiresAt)||!/^[A-Za-z0-9_-]{43}$/.test(p.nonce??'')||!/^[A-Za-z0-9_-]{86}$/.test(p.signature??'')||Object.keys(p).sort().join(',')!=='expiresAt,issuedAt,modality,nonce,signature,version')return false;
  const key=await verifiedTradingApprovalKey(platform,caller);
  return p.modality===key.biometricModality&&verify('sha256',agentSessionApprovalMessage(grant),{key:key.publicKey,dsaEncoding:'ieee-p1363'},Buffer.from(p.signature,'base64url'));
 }catch{return false;}
}
