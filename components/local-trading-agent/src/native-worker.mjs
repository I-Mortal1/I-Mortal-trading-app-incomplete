import {publicErrorCode} from './public-error-code.mjs';
import {types as utilTypes} from 'node:util';
import {isUtf8} from 'node:buffer';
import {publicReply} from './public-native-reply.mjs';
import {snapshotNativeEnvelope} from './native-request-snapshot.mjs';
import {allowsNativeSigningRequest} from './native-signing-route-policy.mjs';
import {isNativeWireId} from './native-wire-id.mjs';
import {isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createNativeTradingHandler} from './native-bridge.mjs';
import {createBankrConversation} from './bankr-conversation.mjs';
import {createChatMarketReader} from './chat-market-data.mjs';
import {SignedRuntimeReleaseVerifier} from './signed-runtime-release.mjs';
import {watchNativeWorkerAbort,publicNativeWorkerFailure} from './native-worker-abort.mjs';
import {parseStrictNativeJson} from './strict-native-json.mjs';

const workerErrors=new Set(['SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED','NATIVE_PUBLIC_REPLY_REQUIRED']);
const methods=new Set(['transaction-history','bankr-credits-history','bankr-credits-status','bankr-credits-review','bankr-credits-pay','bankr-club-checkout-prepare','bankr-club-checkout-fund','bankr-club-checkout-status','bankr-club-checkout-review','bankr-club-checkout-pay','bankr-club-checkout-cancel','bankr-club-checkout-history','bankr-club-status','bankr-club-quote','inference-account-status','inference-account-connect','inference-account-create','inference-account-disconnect','bankr-account-begin','bankr-account-verify','bankr-account-resume','bankr-account-status','bankr-account-cancel','bankr-chat-clear','chat-agent-start','chat-transaction-prepare','chat-transaction-execute','bankr-status','bankr-chat','agent-start','agent-stop','agent-stoppable-connections','agent-trade-performance','cex-link-existing','cex-link-status','paper-quote','enroll','status','disconnect','revoke','paper-order','connect','onboard']);
let importedRelease=null;
// This boundary accepts no caller identity or key material from web content.
// getSession must check the current native-authenticated account on every call.
export function createWorkerDispatcher({allowedOrigin,service,nativeHost,getSession,verifyReleaseCurrent}){
 const origin=new URL(allowedOrigin);
 if(origin.protocol!=='https:'||origin.origin!==allowedOrigin||typeof getSession!=='function'||typeof verifyReleaseCurrent!=='function')throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');
 const handle=createNativeTradingHandler({allowedOrigin,service,nativeHost});
 return async envelope=>{
  try{envelope=snapshotNativeEnvelope(envelope);}catch{return null;}
  if(!envelope||Object.keys(envelope).some(key=>!['sourceOrigin','message'].includes(key))||envelope.sourceOrigin!==allowedOrigin)return null;
  const message=envelope.message;
  if(!message||message.channel!=='imortal.trading.v1'||!isNativeWireId(message.id))return null;
  const failure=error=>({channel:message.channel,id:message.id,ok:false,error});
  if(Object.keys(message).some(key=>!['channel','id','method','payload'].includes(key))||!methods.has(message.method))return failure('EXCHANGE_CONNECTION_FAILED');
  if(!allowsNativeSigningRequest(message.method,message.payload))return failure('SIGNING_ROUTE_REQUIRED');
  try{
   if(await verifyReleaseCurrent()!==true)return failure('SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');
   const session=await getSession();
   if(!session)return failure('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   if(await verifyReleaseCurrent()!==true)return failure('SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');
   // The release lookup can yield while this device/session is revoked.
   // Withhold service admission, not merely the eventual response.
   const admissionSession=await getSession();
   if(!admissionSession||!Object.is(admissionSession,session))return failure('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   // Independent protected service policy still owns atomic session/release
   // admission and must reauthorize effects; these callback checks are not that.
   const reply=await handle({sourceOrigin:allowedOrigin,session,message});
   if(await verifyReleaseCurrent()!==true)return failure('SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');
   // getSession must return the same stable opaque handle while its native
   // session is current. Never serialize or inspect a handle as browser identity.
   const currentSession=await getSession();
   if(!currentSession||!Object.is(currentSession,session))return failure('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   if(await verifyReleaseCurrent()!==true)return failure('SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');
   // No additional await follows this publication check. Joint atomic release/
   // session acceptance is still the protected runtime's responsibility.
   const publicationSession=await getSession();
   if(!publicationSession||!Object.is(publicationSession,session))return failure('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   return publicReply(reply);
  }catch(error){return failure(publicErrorCode(error,workerErrors,'AUTHENTICATED_NATIVE_SESSION_REQUIRED'));}
 };
}

// Trusted launcher data still must not execute getters/proxies while copied.
// This is input hygiene, not module confinement or production authorization.
function loaderInputs(config,capabilities){
 const deny=()=>{throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');};
 const plain=v=>v&&typeof v==='object'&&!utilTypes.isProxy(v)&&[Object.prototype,null].includes(Object.getPrototypeOf(v));
 let nodes=0,bytes=0;const active=new Set();
 function copy(value,depth){
  if(++nodes>30000||depth>32)deny();
  if(value===null||typeof value==='boolean')return value;
  if(typeof value==='number'){if(!Number.isFinite(value))deny();return value;}
  if(typeof value==='string'){bytes+=Buffer.byteLength(value);if(bytes>2_000_000)deny();return value;}
  if(!value||typeof value!=='object'||utilTypes.isProxy(value)||active.has(value))deny();
  const array=Array.isArray(value);
  if(array?Object.getPrototypeOf(value)!==Array.prototype:!plain(value))deny();
  const entries=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(entries),length=array?entries.length.value:0;
  if(keys.length>20000||array&&(!Number.isSafeInteger(length)||length>20000||keys.length!==length+1))deny();
  active.add(value);const out=array?[]:{};
  for(const key of keys){
   const entry=entries[key];if(typeof key!=='string'||!Object.hasOwn(entry,'value'))deny();
   if(array&&key==='length')continue;
   if(!entry.enumerable||['__proto__','constructor','prototype'].includes(key)||array&&(!/^(?:0|[1-9]\d*)$/.test(key)||Number(key)>=length))deny();
   bytes+=Buffer.byteLength(key);if(bytes>2_000_000)deny();
   if(entry.value===undefined&&!array)continue;
   Object.defineProperty(out,key,{value:copy(entry.value,depth+1),enumerable:true});
  }
  active.delete(value);return Object.freeze(out);
 }
 if(!plain(config)||!plain(capabilities))deny();
 const snapshot=copy(config,0),entries=Object.getOwnPropertyDescriptors(capabilities),keys=Reflect.ownKeys(entries),caps={};
 // Keep this a closed native handoff, not a generic capability bag. New roles
 // require separate review; no shell/storage/credential/signer callback here.
 const allowed=new Set(['runtimeReleaseVerifier','proveTradingDevicePossession']);
 if(keys.length>allowed.size)deny();
 for(const key of keys){
  const entry=entries[key];
  if(typeof key!=='string'||!allowed.has(key)||!entry.enumerable||!Object.hasOwn(entry,'value'))deny();
  if(entry.value&&(typeof entry.value==='object'||typeof entry.value==='function')&&utilTypes.isProxy(entry.value))deny();
  if(key==='proveTradingDevicePossession'&&typeof entry.value!=='function')deny();
  if(key==='runtimeReleaseVerifier'&&(!SignedRuntimeReleaseVerifier.isVerifier(entry.value)||Object.getPrototypeOf(entry.value)!==SignedRuntimeReleaseVerifier.prototype||Reflect.ownKeys(entry.value).length!==0))deny();
  Object.defineProperty(caps,key,{value:entry.value,enumerable:true});
 }
 const fields=new Set(['runtimeModule','runtimeSha256','runtimeReleaseRoot','runtimeReleaseManifest','allowedOrigin','execution','inference','bankr']);
 if(Object.keys(snapshot).some(k=>!fields.has(k)))deny();
 for(const name of ['execution','inference','bankr']){
  if(!Object.hasOwn(snapshot,name))continue;
  const value=snapshot[name],allowed=name==='execution'?['enabled','ownerKeyPolicy']:name==='bankr'?['enabled','model','privacy']:['enabled'];
  if(!plain(value)||Object.keys(value).some(k=>!allowed.includes(k))||Object.hasOwn(value,'enabled')&&typeof value.enabled!=='boolean')deny();
  if(name==='execution'&&Object.hasOwn(value,'ownerKeyPolicy')&&value.ownerKeyPolicy!=='isolated')deny();
  if(name==='bankr'&&(Object.hasOwn(value,'privacy')&&!['private','zdr'].includes(value.privacy)||Object.hasOwn(value,'model')&&(typeof value.model!=='string'||!value.model||value.model.length>128||/[\x00-\x20\x7f]/.test(value.model))))deny();
 }
 if(Object.hasOwn(snapshot,'allowedOrigin')){
  try{const origin=new URL(snapshot.allowedOrigin);if(typeof snapshot.allowedOrigin!=='string'||origin.protocol!=='https:'||origin.origin!==snapshot.allowedOrigin)deny();}catch{deny();}
 }
 return [snapshot,Object.freeze(caps)];
}

export async function loadNativeRuntime(config,nativeCapabilities={}){
 try{[config,nativeCapabilities]=loaderInputs(config,nativeCapabilities);}catch{throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');}
 if(['proveDevicePossession','signTradingGrant','ownerPrivateKey','walletPrivateKey','exportOwnerKey','decryptOwnerKey'].some(k=>nativeCapabilities[k]!==undefined)||config?.execution?.enabled===true&&config.execution.ownerKeyPolicy!=='isolated')throw Error('OWNER_KEY_USE_FORBIDDEN');
 // No authoritative production-root bridge is installed in this loader yet.
 // Deny before importing a runtime: module initialization itself may have effects.
 // A config flag, pinned entry hash or device proof is not TEE authorization.
 if(config?.execution?.enabled!==undefined&&typeof config.execution.enabled!=='boolean')throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');
 if(config?.execution?.enabled===true)throw Error('TEE_PRODUCTION_ACTIVATION_REQUIRED');
 if(config?.inference?.enabled!==undefined&&typeof config.inference.enabled!=='boolean')throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');
 if(config?.inference?.enabled===true)throw Error('TEE_EXTERNAL_SERVICE_ACTIVATION_REQUIRED');
 if(config?.bankr?.enabled!==undefined&&typeof config.bankr.enabled!=='boolean')throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');
 if(config?.bankr?.enabled===true)throw Error('TEE_EXTERNAL_SERVICE_ACTIVATION_REQUIRED');
 if(!config||typeof config.runtimeModule!=='string'||!isAbsolute(config.runtimeModule)||!(/^[a-f0-9]{64}$/.test(config.runtimeSha256??'')))throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');
 if(!(nativeCapabilities.runtimeReleaseVerifier instanceof SignedRuntimeReleaseVerifier))throw Error('SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');
 // The verifier checks the signature and independent current/immutable
 // authorities before walking the signed public inventory. Do not read an
 // arbitrary config-selected path first, even when a matching hash is supplied.
 const release=await nativeCapabilities.runtimeReleaseVerifier.verify({root:config.runtimeReleaseRoot,
  manifest:config.runtimeReleaseManifest,entry:config.runtimeModule});
 if(release.entrySha256!==config.runtimeSha256)throw Error('UNVERIFIED_NATIVE_RUNTIME');
 const releaseIdentity=JSON.stringify([config.runtimeReleaseRoot,config.runtimeModule,release.manifestDigest]);
 // Node caches the entry AND its dependencies. Never hot-switch a different
 // release/entry in this process after verification; start a fresh worker.
 if(importedRelease!==null&&importedRelease!==releaseIdentity)throw Error('NATIVE_RUNTIME_RESTART_REQUIRED');
 await nativeCapabilities.runtimeReleaseVerifier.assertCurrent(release);
 // Another verified load may have claimed the process while currentness awaited.
 // Keep this recheck and assignment synchronous, before any module initialization.
 if(importedRelease!==null&&importedRelease!==releaseIdentity)throw Error('NATIVE_RUNTIME_RESTART_REQUIRED');
 importedRelease=releaseIdentity;
 // The verifier additionally requires independent current-release and immutable
 // native installation authorities. No signed manifest/config alone activates.
 const module=await import(pathToFileURL(config.runtimeModule).href);
 // Import can await module initialization. Recheck before granting the
 // factory its configuration/capabilities; a post-factory check is too late.
 await nativeCapabilities.runtimeReleaseVerifier.assertCurrent(release);
 if(typeof module.createNativeTradingRuntime!=='function')throw Error('INVALID_NATIVE_WORKER_CONFIGURATION');
 const runtime=await module.createNativeTradingRuntime(config,Object.freeze({...nativeCapabilities}));
 if(runtime?.service?.usesDevelopmentLocalExecution===true)throw Error('TEE_PROTECTED_EXECUTION_REQUIRED');
 if(runtime?.service?.usesDevelopmentInferenceAdapters===true)throw Error('TEE_PROTECTED_INFERENCE_REQUIRED');
 await nativeCapabilities.runtimeReleaseVerifier.assertCurrent(release);
 Object.defineProperty(runtime,'verifyReleaseCurrent',{value:()=>nativeCapabilities.runtimeReleaseVerifier.assertCurrent(release),writable:false,configurable:false});
 if(nativeCapabilities.proveTradingDevicePossession&&runtime?.nativeHost?.proveTradingDevicePossession!==nativeCapabilities.proveTradingDevicePossession)
  throw Error('NATIVE_DEVICE_PROOF_PROVIDER_REQUIRED');
 const enabled=config.execution?.enabled===true;
 if(enabled&&(config.execution.ownerKeyPolicy!=='isolated'||typeof runtime?.nativeHost?.verifiedTradingApprovalKey!=='function'||typeof runtime?.nativeHost?.proveTradingDevicePossession!=='function'||typeof runtime?.nativeHost?.requestAgentTradingAuthorization!=='function'||['proveDevicePossession','signTradingGrant','ownerPrivateKey','walletPrivateKey','exportOwnerKey','decryptOwnerKey'].some(k=>runtime.nativeHost[k]!==undefined)))throw Error('OWNER_KEY_USE_FORBIDDEN');
 // No production inference-account signing authority is composed by this loader.
 // A signed module or config flag alone must not enable a new signing surface.
 if(runtime?.nativeHost)Object.defineProperty(runtime.nativeHost,'inferenceAccountEnrollmentEnabled',{value:false,writable:false,configurable:false});
 if(runtime?.nativeHost)Object.defineProperty(runtime.nativeHost,'liveExecutionEnabled',{value:enabled,writable:false,configurable:false});
 if(config.bankr?.enabled===true){
  // Only an authenticated typed broker transport may cross into a model harness.
  // No provider credential resolver or general HTTP fallback is installed here.
  if(typeof runtime?.nativeHost?.completeBankrModel!=='function')throw Error('PROTECTED_MODEL_COMPLETION_REQUIRED');
  const inspectConnection=runtime.nativeHost.inspectUntrustedConnection?.bind(runtime.nativeHost);
  runtime.nativeHost.bankrChat=createBankrConversation({completeModel:runtime.nativeHost.completeBankrModel.bind(runtime.nativeHost),inspectConnection,model:config.bankr.model,privacy:config.bankr.privacy??'private'});
  runtime.nativeHost.chatMarketRead??=createChatMarketReader({origin:config.allowedOrigin});
 }
 return runtime;
}

// Bounded newline framing; process one request at a time and do not retry writes.
export async function serveNativeWorker({input,output,dispatch,signal}){
 const waits=new Set();
 const lifetime=watchNativeWorkerAbort(signal,()=>{for(const cancel of [...waits])cancel();try{input.destroy?.();}catch{}});
 try{
 lifetime.check();
 let pending=Buffer.alloc(0);
 for await(const chunk of input){
  if(utilTypes.isProxy(chunk)||typeof chunk!=='string'&&!Buffer.isBuffer(chunk))throw Error('INVALID_NATIVE_REQUEST');
  // Native pipes yield buffers. Bound text adapters before encoding; never
  // concatenate an unbounded chunk just to discover an oversized frame.
  if(typeof chunk==='string'&&Buffer.byteLength(chunk)>1048576)throw Error('NATIVE_REQUEST_TOO_LARGE');
  const bytes=typeof chunk==='string'?Buffer.from(chunk):chunk;
  let start=0;
  while(start<bytes.length){
   const end=bytes.indexOf(10,start),stop=end<0?bytes.length:end,part=bytes.subarray(start,stop);
   if(pending.length+part.length>32768)throw Error('NATIVE_REQUEST_TOO_LARGE');
   const frame=pending.length?Buffer.concat([pending,part]):part;
   if(end<0){pending=Buffer.from(frame);break;}
   pending=Buffer.alloc(0);start=end+1;
   if(!isUtf8(frame))throw Error('INVALID_NATIVE_REQUEST');
   const line=frame.toString('utf8');
   let envelope;try{envelope=parseStrictNativeJson(line);}catch{throw Error('INVALID_NATIVE_REQUEST');}
   lifetime.check();
   const response=await Promise.race([dispatch(envelope),lifetime.interrupted]);
   lifetime.check();
   if(!response)throw Error('INVALID_NATIVE_REQUEST');
   const wire=JSON.stringify(publicReply(response));
   if(Buffer.byteLength(wire)>262000)throw Error('NATIVE_REPLY_TOO_LARGE');
   if(!output.write(wire+'\n'))await Promise.race([new Promise((resolve,reject)=>{
    let timer;
    const clean=()=>{clearTimeout(timer);waits.delete(cancel);output.removeListener('drain',drained);output.removeListener('error',failed);output.removeListener('close',closed);};
    const drained=()=>{clean();resolve();},failed=()=>{clean();reject(Error('NATIVE_OUTPUT_FAILED'));},closed=()=>{clean();reject(Error('NATIVE_OUTPUT_CLOSED'));};
    const cancel=()=>{clean();reject(Error('NATIVE_WORKER_ABORTED'));};waits.add(cancel);
    timer=setTimeout(()=>{clean();reject(Error('NATIVE_OUTPUT_DEADLINE'));},5000);
    output.once('drain',drained);output.once('error',failed);output.once('close',closed);
    if(output.destroyed===true||output.writableEnded===true)closed();
   }),lifetime.interrupted]);
   lifetime.check();
  }
 }
 if(pending.length)throw Error('INCOMPLETE_NATIVE_REQUEST');
 lifetime.check();
 }catch(error){lifetime.check();throw publicNativeWorkerFailure(error);}
 finally{for(const cancel of [...waits])cancel();lifetime.close();}
}
