import {getAddress,keccak256} from 'ethers';
import {types} from 'node:util';
import {digest} from './I_Mortal-public-canonical.mjs';
import {normalizeEvmEnvelope,verifyEvmSignedEnvelope,snapshotEvmSignOnlyReply} from './I_Mortal-evm-signing-envelope.mjs';
import {snapshotManualPlanData} from './manual-plan-snapshot.mjs';
import {captureManualExecutionJournal} from './I_Mortal-manual-executor-options.mjs';
import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
const actions=new Set(['swap','sell','send','buy']);
const invalidConfiguration=()=>{throw Error('MANUAL_TEE_GATEWAY_REQUIRED');};
function signerPorts(value){
 if(!value||typeof value!=='object'||types.isProxy(value))invalidConfiguration();
 const prototype=Object.getPrototypeOf(value);
 if(prototype!==Object.prototype&&prototype!==null)invalidConfiguration();
 const allowed=['configuration','nativeHost','nativeWallet','journal','resolveAuthorization'],keys=Reflect.ownKeys(value),result=Object.create(null);
 if(keys.length>allowed.length)invalidConfiguration();
 for(const key of keys){
  if(typeof key!=='string'||!allowed.includes(key))invalidConfiguration();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))invalidConfiguration();
  result[key]=descriptor.value;
 }
 return result;
}
function signerMethod(value,name){
 if(!value||!['object','function'].includes(typeof value)||types.isProxy(value))invalidConfiguration();
 for(let owner=value,depth=0;owner&&depth<16;depth++){
  if(types.isProxy(owner))invalidConfiguration();
  const descriptor=Object.getOwnPropertyDescriptor(owner,name);
  if(descriptor){
   if(!Object.hasOwn(descriptor,'value')||typeof descriptor.value!=='function'||types.isProxy(descriptor.value)||types.isGeneratorFunction(descriptor.value))invalidConfiguration();
   return descriptor.value;
  }
  owner=Object.getPrototypeOf(owner);
 }
 invalidConfiguration();
}
const frozen=value=>{if(value&&typeof value==='object'){Object.values(value).forEach(frozen);Object.freeze(value);}return value;};
const version=/^projects\/[a-z][a-z0-9-]{4,61}[a-z0-9]\/locations\/[a-z0-9-]+\/keyRings\/[A-Za-z0-9_-]{1,63}\/cryptoKeys\/[A-Za-z0-9_-]{1,63}\/cryptoKeyVersions\/[1-9][0-9]*$/;
export function validManualExecutionSigner(value){
 try{
  if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return false;
  if(Reflect.ownKeys(value).length!==5)return false;
  const entries=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(entries),required=['keyAddress','keyFingerprint','keyRef','provider','purpose'];
  if(keys.length!==5||keys.some(key=>typeof key!=='string'||!required.includes(key))||required.some(key=>!entries[key]?.enumerable||!Object.hasOwn(entries[key],'value')||typeof entries[key].value!=='string'||entries[key].value.length>1024))return false;
  const {keyAddress,keyFingerprint,keyRef,provider,purpose}=Object.fromEntries(required.map(key=>[key,entries[key].value]));
  return provider==='imortal-tee-hsm'&&purpose==='manual-wallet'&&version.exec(keyRef)?.[0]===keyRef&&keyFingerprint.length===64&&/^[a-f0-9]{64}$/.test(keyFingerprint)&&!/^0+$/.test(keyFingerprint)&&keyAddress.length===42&&!/^0x0{40}$/i.test(getAddress(keyAddress));
 }catch{return false;}
}
// I_Mortal public identity only. A descriptor is not authorization or custody
// evidence; each native recheck still needs current independent binding.
export function snapshotManualExecutionSigner(value){
 try{
  if(!validManualExecutionSigner(value))throw Error();
  return snapshotManualPlanData(value);
 }catch{throw Error('CHAT_CONNECTIONS_REQUIRED');}
}
// I_Mortal immutable public configuration; format is not custody acceptance.
export function snapshotManualSignerConfiguration(value){
 try{
  const c=snapshotManualPlanData(value),required=['provider','purpose','keyRef','keyFingerprint','accountId','ownerDeviceId','chainId','signerAddress'];
  if(Object.keys(c).length!==required.length||required.some(key=>!Object.hasOwn(c,key))||Object.keys(c).some(key=>!required.includes(key)))throw Error();
  if(!validManualExecutionSigner({provider:c.provider,purpose:c.purpose,keyAddress:c.signerAddress,keyRef:c.keyRef,keyFingerprint:c.keyFingerprint})||['accountId','ownerDeviceId'].some(key=>typeof c[key]!=='string'||!c[key]||c[key].length>256||/[\x00-\x20\x7f]/.test(c[key])))throw Error();
  if(typeof c.chainId==='number'?!Number.isSafeInteger(c.chainId)||c.chainId<=0:typeof c.chainId!=='string'||/^[1-9]\d{0,15}$/.exec(c.chainId)?.[0]!==c.chainId)throw Error();
  if(BigInt(c.chainId)>BigInt(Number.MAX_SAFE_INTEGER))throw Error();
  return Object.freeze({...c,signerAddress:getAddress(c.signerAddress)});
 }catch{throw Error('MANUAL_TEE_GATEWAY_REQUIRED');}
}
// Trusted native composition only. No vault/agent credentials, HTTP, private-key
// input or software fallback. Native methods must verify protected current
// gateway identity/role and exact approval; caller booleans are never that proof.
export class TeeManualEvmSignOnly{
 #config;#host;#read;#transition;#authorize;#binding;#sign;
 constructor(options){
  const {configuration,nativeHost,nativeWallet,journal,resolveAuthorization}=signerPorts(options);
  const c=snapshotManualSignerConfiguration(configuration);
  if(typeof resolveAuthorization!=='function'||types.isProxy(resolveAuthorization))invalidConfiguration();
  const binding=signerMethod(nativeWallet,'verifyManualSignerBinding'),sign=signerMethod(nativeWallet,'signManualTransaction');
  const journalPort=captureManualExecutionJournal(journal);
  const read=signerMethod(journalPort,'read'),transition=signerMethod(journalPort,'transition');
  // Capture reviewed methods once; later public property replacement must not
  // redirect a journal effect. This is not independent admission/currentness.
  this.#config=c;this.#host=nativeHost;this.#read=Function.prototype.bind.call(read,journalPort);this.#transition=Function.prototype.bind.call(transition,journalPort);this.#authorize=resolveAuthorization;this.#binding=Function.prototype.bind.call(binding,nativeWallet);this.#sign=Function.prototype.bind.call(sign,nativeWallet);
 }
 async sign(options){
  requireAcceptedTreasuryJitSigning();
  const {purpose,action,caller,requestId,transaction,authorization}=options;
  try{
   if(this.#host?.liveExecutionEnabled!==true)throw Error('LIVE_EXECUTION_DISABLED');
   if(purpose!=='manual-wallet'||!actions.has(action))throw Error('MANUAL_SIGNING_ROUTE_REQUIRED');
   requireAcceptedTreasuryJitSigning();
   if(['ownerPrivateKey','walletPrivateKey','exportOwnerKey','decryptOwnerKey'].some(k=>this.#host[k]!==undefined))throw Error('OWNER_KEY_USE_FORBIDDEN');
   const c=this.#config,who=Object.freeze(structuredClone(caller)),tx=normalizeEvmEnvelope(transaction),proof=structuredClone(authorization);
   if(who.accountId!==c.accountId||who.ownerDeviceId!==c.ownerDeviceId||tx.chainId!==String(c.chainId))throw Error('MANUAL_SIGNING_ROUTE_REQUIRED');
   const row=this.#read(who,requestId);
   if(!row||row.state!=='reserved'||row.chain!==tx.chainId||row.signer!==c.signerAddress.toLowerCase()||row.nonce!==tx.nonce)throw Error('EXECUTION_RESERVATION_REQUIRED');
   const scope=frozen({caller:who,requestId,purpose,action,provider:c.provider,role:'gateway',keyRef:c.keyRef,keyFingerprint:c.keyFingerprint,signerAddress:c.signerAddress,planDigest:row.plan_digest,envelopeDigest:digest(tx),transaction:tx,authorization:proof,ownerPrivateKeyUseAllowed:false});
   if(await this.#binding(scope)!==true||await this.#authorize(scope)!==true||await this.#binding(scope)!==true)throw Error('MANUAL_TEE_APPROVAL_REQUIRED');
   this.#transition(who,requestId,'reserved','signing');
   try{
    // Protected native IPC composition only: never accept a caller-supplied
    // thenable. The producer must decode bounded wire data before resolving;
    // hooks run inside a malicious producer cannot be undone by this consumer.
    const operation=this.#sign(scope);
    if(types.isProxy(operation)||!types.isPromise(operation))throw Error('MANUAL_SIGNING_UNCERTAIN');
    const result=snapshotEvmSignOnlyReply(await operation);
    if(result?.status!=='sign_only'||result.keyRef!==c.keyRef||result.keyFingerprint!==c.keyFingerprint||!verifyEvmSignedEnvelope(tx,result.signed_tx,c.signerAddress)||result.tx_hash?.toLowerCase()!==keccak256(result.signed_tx)||await this.#binding(scope)!==true||await this.#authorize(scope)!==true||await this.#binding(scope)!==true)throw Error('MANUAL_SIGNING_UNCERTAIN');
    this.#transition(who,requestId,'signing','signed',result.tx_hash.toLowerCase());return Object.freeze({signedTransaction:result.signed_tx,reference:result.tx_hash.toLowerCase()});
   }catch{this.#transition(who,requestId,'signing','uncertain');throw Error('MANUAL_SIGNING_UNCERTAIN');}
  }catch(error){
   const allowed=new Set(['LIVE_EXECUTION_DISABLED','TEE_PROTECTED_EXECUTION_REQUIRED','MANUAL_SIGNING_ROUTE_REQUIRED','OWNER_KEY_USE_FORBIDDEN','EXECUTION_RESERVATION_REQUIRED','MANUAL_TEE_APPROVAL_REQUIRED','MANUAL_SIGNING_UNCERTAIN']);let code='MANUAL_SIGNING_DENIED_OR_UNCERTAIN';
   try{const d=Object.getOwnPropertyDescriptor(error,'message');if(d&&'value'in d&&allowed.has(d.value))code=d.value;}catch{}throw Error(code);
  }
 }
}
