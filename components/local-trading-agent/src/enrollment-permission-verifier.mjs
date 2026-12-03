// Native IPC/session context only. This bridge supplies no transport, attestation,
// enrollment grant issuer or root authority. Those remain deployment dependencies.
import {TeeTradingAdapter} from './tee-trading-adapter.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {snapshotAgentEnvelope} from './native-request-snapshot.mjs';
import {ProtectedCexBindingCommit} from './cex-binding-record.mjs';
import {pinGateway} from './pinned-gateway.mjs';
const cex=new Set(['robinhood','binance','coinbase','bybit','bitget','kraken','lbank','okx','kucoin']);
const callerFields=['accountId','agentId','ownerDeviceId','sessionId'];
const exact=(v,fields)=>v&&Object.getPrototypeOf(v)===Object.prototype&&Object.keys(v).sort().join(',')===[...fields].sort().join(',');
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&v!=='0'.repeat(64);
const id=v=>typeof v==='string'&&/^[-A-Za-z0-9_:.]{1,160}$/.test(v);
const deny=()=>{throw Error('TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED');};
const snapshot=value=>snapshotAgentEnvelope({message:value}).message;

export class EnrollmentPermissionVerifier {
 #gateway;#resolve;#authenticate;#recordEvidence;#clock;#busy=new Set();
 constructor({gateway,resolveEnrollment,authenticateCurrentCaller,recordPermissionEvidence,clock=Date.now}){
  if(typeof resolveEnrollment!=='function'||typeof authenticateCurrentCaller!=='function'
    ||typeof recordPermissionEvidence!=='function'||typeof clock!=='function')deny();
  this.#gateway=pinGateway(gateway,['verifyBinding','verifyCurrentChannel','executeTradingOperation'],
   'TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED');
  this.#resolve=resolveEnrollment;this.#authenticate=authenticateCurrentCaller;
  this.#recordEvidence=recordPermissionEvidence;this.#clock=clock;
 }
 async verifyEnrollmentPermissions(input){
  requireAcceptedExchangeEgress();
  let adapter=null,key=null,active=true;
  try{
   const command=snapshot(input);
   if(!exact(command,['protocol','requestId',...callerFields,'exchangeId','network','executionRef'])
     ||command.protocol!=='imortal-tee-enrollment-permissions-v1'
     ||typeof command.requestId!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(command.requestId)
     ||!callerFields.every(k=>id(command[k]))||!cex.has(command.exchangeId)||command.network!=='Exchange account'||!hex(command.executionRef))deny();
   let last=-1;
   const now=()=>{
    if(!active)deny();
    const value=this.#clock();
    this.#gateway.current();
    if(!Number.isSafeInteger(value)||value<0||value>Number.MAX_SAFE_INTEGER-120000||value<last)deny();
    last=value;
    return value;
   };
   const before=now();
   const currentCaller=async()=>{
    now();const caller=snapshot(await this.#authenticate());now();
    if(!callerFields.every(k=>caller?.[k]===command[k]))deny();
    return Object.fromEntries(callerFields.map(k=>[k,caller[k]]));
   };
   await currentCaller();
   const lockKey=digest(callerFields.map(k=>command[k]).concat(command.exchangeId,command.network,command.executionRef));
   if(this.#busy.has(lockKey)||this.#busy.size>=128)deny();this.#busy.add(lockKey);key=lockKey;
   const resolved=snapshot(await this.#resolve(structuredClone(command)));await currentCaller();
   if(!exact(resolved,['grant','binding']))deny();
   if(Buffer.byteLength(JSON.stringify(resolved))>16384)deny();
   const noSecrets=(v,depth=0)=>{if(depth>12)deny();if(v&&typeof v==='object')for(const [k,item] of Object.entries(v)){if(/^(private_?key|seed|mnemonic|secret|api_?secret|credentials|password|api_?key|access_?token|refresh_?token|url|endpoint)$/i.test(k))deny();noSecrets(item,depth+1);}};
   noSecrets(resolved);
   const {grant,binding}=resolved;
   const checkGrant=()=>{
    const time=now();
    if(!grant||!binding||!callerFields.every(k=>grant[k]===command[k])
      ||grant.exchangeId!==command.exchangeId||grant.network!==command.network||grant.executionRef!==command.executionRef
      ||grant.purpose!=='enrollment-permissions'||!Array.isArray(grant.actions)||grant.actions.length!==1||grant.actions[0]!=='exchange.permissions'
      ||!hex(grant.credentialRef)||!hex(grant.bindingHash)
      ||!Number.isSafeInteger(grant.issuedAt)||!Number.isSafeInteger(grant.expiresAt)
      ||grant.issuedAt>time||grant.issuedAt<0||grant.expiresAt<=time||grant.expiresAt>grant.issuedAt+120000
      ||!['accountId','ownerDeviceId','exchangeId','network','bindingHash','executionRef'].every(k=>binding[k]===grant[k]))deny();
   };
   const authorize=async()=>{
    checkGrant();const caller=await currentCaller();
    if(await this.#gateway.invoke('verifyBinding',caller,{exchangeId:command.exchangeId,network:command.network,configuration:{executionRef:command.executionRef}})!==true)deny();
    await currentCaller();checkGrant();return true;
   };
   await authorize();
   // The adapter still verifies the actual current channel and exact command digest.
   // Parent enrollment/session checks also run inside every gateway authorize call.
   const gateway={
    verifyCurrentChannel:async(g,c)=>{await authorize();const valid=await this.#gateway.invoke('verifyCurrentChannel',g,c);await authorize();return valid;},
    executeTradingOperation:async(g,c,{authorize:channelAuthorize})=>{
     await authorize();
     return this.#gateway.invoke('executeTradingOperation',g,c,{authorize:async()=>{
      await authorize();await channelAuthorize();await authorize();return true;
     }});
    },
   };
   adapter=new TeeTradingAdapter({gateway,grant,binding,clock:now});
   if(await adapter.verifyTradingPermissions()!==true)deny();
   await authorize();const checkedAt=now(),expiresAt=Math.min(grant.expiresAt,before+120000);
   if(checkedAt>=expiresAt)deny();
   const commandDigest=digest(command);
   const evidence=Object.freeze({protocol:'imortal-cex-permission-evidence-v1',
    ...Object.fromEntries(callerFields.map(key=>[key,command[key]])),
    exchangeId:command.exchangeId,network:command.network,executionRef:command.executionRef,
    commandDigest,checkedAt,expiresAt,verified:true,
    credentialRef:grant.credentialRef,bindingHash:grant.bindingHash});
   const evidenceCurrent=async()=>{await authorize();if(now()>=expiresAt)deny();return true;};
   if(await this.#recordEvidence(evidence,{authorize:evidenceCurrent})!==true)deny();
   await evidenceCurrent();
   return Object.freeze({protocol:'imortal-tee-enrollment-permissions-result-v1',commandDigest,verified:true,checkedAt,expiresAt});
  }catch{deny();}
  finally{active=false;try{if(adapter)await adapter.close();}finally{if(key)this.#busy.delete(key);}}
 }
}

// The native host exposes only verification and commit. Private evidence and
// storage ports stay inside its measured composition.
export function createProtectedCexEnrollmentGateway({verifier, bindingCommit}) {
 if (Object.getPrototypeOf(verifier ?? {}) !== EnrollmentPermissionVerifier.prototype
     || Object.getPrototypeOf(bindingCommit ?? {}) !== ProtectedCexBindingCommit.prototype) deny();
 return Object.freeze({
  verifyEnrollmentPermissions: EnrollmentPermissionVerifier.prototype.verifyEnrollmentPermissions.bind(verifier),
  commitCexBinding: ProtectedCexBindingCommit.prototype.commitCexBinding.bind(bindingCommit),
 });
}
