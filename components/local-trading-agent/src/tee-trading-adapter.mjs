import {pinGateway} from './pinned-gateway.mjs';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {publicReply} from './public-native-reply.mjs';
import {walletPaidDexSubmission} from './wallet-gas-authorization.mjs';
// Native client only. The gateway must verify the actual attested peer/channel
// and execute ProtectedTradingOperations with an independent current root commit.
// Callback presence/config flags are NOT attestation. No local network fallback.
import {randomUUID} from 'node:crypto';
import {digest} from './storage.mjs';
const id=v=>typeof v==='string'&&/^[-A-Za-z0-9_:.]{1,160}$/.test(v);
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const exact=(v,fields)=>v&&Object.getPrototypeOf(v)===Object.prototype&&Object.keys(v).sort().join(',')===[...fields].sort().join(',');
const denied=()=>{throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');};
// Called only with already validated public data, never provider objects.
function immutableCopy(value){
 const result=structuredClone(value);
 function freeze(item){if(item&&typeof item==='object'){for(const child of Object.values(item))freeze(child);Object.freeze(item);}}
 freeze(result);return result;
}
export class TeeTradingAdapter {
 #port;#grant;#binding;#clock;#last=-1;#closed=false;#pending=false;#gasDriver;
 constructor(options){
  requireAcceptedExchangeEgress();
  let {gateway,grant,binding,clock=Date.now,gasDriver}=options;
  const port=pinGateway(gateway,['verifyCurrentChannel','executeTradingOperation'],'TEE_PROTECTED_EXECUTION_REQUIRED');
  try{grant=structuredClone(publicReply(grant));binding=structuredClone(publicReply(binding));}catch{denied();}
  if(!grant||!binding||typeof clock!=='function'||!Number.isSafeInteger(grant.expiresAt)||grant.expiresAt<=0||!id(grant.credentialRef)||!hex(grant.bindingHash)||['accountId','exchangeId','ownerDeviceId','network'].some(k=>typeof grant[k]!=='string'||!grant[k].length||grant[k].length>160||/[\x00-\x1f\x7f]/.test(grant[k]))||['accountId','exchangeId','ownerDeviceId','network','bindingHash'].some(k=>grant[k]!==binding[k]))denied();
  this.#port=port;this.#grant=grant;this.#binding=binding;this.#clock=clock;this.#gasDriver=gasDriver;
 }
 async #call(action,parameters,validate){
  if(this.#closed||this.#pending)denied();this.#pending=true;let dispatched=false,active=true;
  try{
   const port=this.#port;port.current();
   parameters=structuredClone(publicReply(parameters));
   const inspect=v=>{if(v&&typeof v==='object'){for(const [k,item]of Object.entries(v)){if(/^(private_?key|seed|mnemonic|secret|password|api_?key|access_?token|refresh_?token|url|endpoint)$/i.test(k))denied();inspect(item);}}};
   inspect(parameters);if(Buffer.byteLength(JSON.stringify(parameters))>16384)denied();
   const command=Object.freeze({protocol:'imortal-tee-trading-command-v1',requestId:randomUUID(),action,exchangeId:this.#grant.exchangeId,credentialRef:this.#grant.credentialRef,bindingHash:this.#binding.bindingHash,parameters:structuredClone(parameters)});
   const expected=digest(command);
   const checkCurrent=()=>{if(!active)denied();const now=this.#clock();if(!Number.isSafeInteger(now)||now<0||now<this.#last||now>=this.#grant.expiresAt||this.#closed)denied();this.#last=now;};
   const authorize=async()=>{
    checkCurrent();
    if(await port.invoke('verifyCurrentChannel',immutableCopy(this.#grant),immutableCopy(command))!==true)denied();
    checkCurrent();return true;
   };
   await authorize();
   checkCurrent();
   dispatched=true;
   const envelope=structuredClone(publicReply(await port.invoke('executeTradingOperation',immutableCopy(this.#grant),immutableCopy(command),Object.freeze({authorize}))));
   await authorize();
   checkCurrent();
   if(!exact(envelope,['protocol','commandDigest','result'])||envelope.protocol!=='imortal-tee-trading-result-v1'||envelope.commandDigest!==expected||!validate(envelope.result))denied();
   return envelope.result;
  }catch{throw Error(dispatched?'TEE_PROTECTED_EXECUTION_UNCERTAIN':'TEE_PROTECTED_EXECUTION_REQUIRED');}finally{active=false;this.#pending=false;}
 }
 probe(){return this.#call('exchange.probe',{},r=>exact(r,['authenticated','permissionVerificationRequired'])&&r.authenticated===true&&r.permissionVerificationRequired===true);}
 async verifyTradingPermissions(){try{return (await this.#call('exchange.permissions',{},r=>exact(r,['verified'])&&r.verified===true)).verified;}catch{return false;}}
 placeLimit(intent){return this.#call('exchange.order',intent,r=>exact(r,['id'])&&id(r.id));}
 cancel(orderId,market){return this.#call('exchange.cancel',{orderId,market},r=>exact(r,['id'])&&r.id===orderId);}
 order(orderId,market){return this.#call('exchange.status',{orderId,market},r=>exact(r,['id','symbol','status','filled','remaining'])&&r.id===orderId&&r.symbol===market&&['open','closed','canceled','expired','rejected'].includes(r.status)&&['filled','remaining'].every(k=>typeof r[k]==='number'&&Number.isFinite(r[k])&&r[k]>=0));}
 buildSwap(intent){return this.#call('wallet.prepare-swap',intent,r=>exact(r,['exchangeId','planRef','planDigest'])&&r.exchangeId===this.#grant.exchangeId&&hex(r.planRef)&&hex(r.planDigest));}
 submit(plan,authorization){try{plan=structuredClone(publicReply(plan));authorization=structuredClone(publicReply(authorization));if(digest(authorization?.grant)!==digest(this.#grant)||!this.#grant.wallet)denied();}catch{denied();}
  return walletPaidDexSubmission({driver:this.#gasDriver,venue:this.#grant.exchangeId,network:this.#grant.network,wallet:this.#grant.wallet,plan,authorization,
   validate:scope=>!this.#closed&&digest(scope.authorization.grant)===digest(this.#grant),
   submit:(scope,reservation)=>this.#call('wallet.swap',{plan:scope.plan,intent:scope.authorization.intent,gasAuthorization:reservation},r=>exact(r,['hash'])&&id(r.hash))});}
 async close(){this.#closed=true;}
}
