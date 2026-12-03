import {pinGateway as captureGateway} from './pinned-gateway.mjs';
import {types as utilTypes} from 'node:util';
import {publicReply} from './public-native-reply.mjs';
import {publicErrorCode} from './public-error-code.mjs';
// Native client port for a root-authorized, attested TEE service. No local
// credentials, raw provider networking or caller-selected endpoints are accepted.
// The native gateway MUST bind the actual attested channel and execute the
// Python ProtectedInferenceOperations workflow; a name/config flag is not proof.
const providers=new Set(['surplus','nosana','morpheus','akash','io-net','bittensor']);
const same=(a,b)=>['accountId','agentId','ownerDeviceId','sessionId'].every(k=>a?.[k]&&a[k]===b?.[k]);
const fields=new Set(['providerId','status','connected','accountKind','existingAccountAvailable','embeddedEnrollmentAvailable','canPublish','canEarn','canTrade','remoteCredentialRevoked']);
const states=new Set(['not-connected','connected','reserved','uncertain','verification-required','disconnected','reauthorization-required','tee-setup-required']);
const accountErrors=new Set(['INFERENCE_ACCOUNT_CONSENT_REQUIRED','INFERENCE_ACCOUNT_BUSY','INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED','INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED','AUTHENTICATED_NATIVE_SESSION_REQUIRED']);
const referenceErrors=new Set(['INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED']);
const deny=()=>{throw Error('TEE_PROTECTED_INFERENCE_REQUIRED');};
// Public identity references only; this projection does not authenticate them.
function identity(value){
 try{
  const row=publicReply(value),names=['accountId','agentId','ownerDeviceId','sessionId'];
  if(!row||Object.keys(row).length!==names.length||Object.keys(row).some(k=>!names.includes(k))||names.some(k=>typeof row[k]!=='string'||!row[k].length||row[k].length>256||/[\x00-\x20\x7f]/.test(row[k])))deny();
  return Object.freeze(Object.fromEntries(names.map(k=>[k,row[k]])));
 }catch{deny();}
}
// Captured per-method binding retained by the instance; no accessor/proxy calls.
function gatewayPort(gateway,method){return captureGateway(gateway,[method,'verifyCurrentChannel'],'TEE_PROTECTED_INFERENCE_REQUIRED');}
// Configuration projection only; not channel or device authentication.
function inferenceConfiguration(value){
 if(!value||typeof value!=='object'||utilTypes.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const fields=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(fields);
 if(!keys.includes('authenticate')||keys.some(key=>typeof key!=='string'||!['authenticate','gateway'].includes(key)||!fields[key].enumerable||!Object.hasOwn(fields[key],'value')))deny();
 const authenticate=fields.authenticate.value,gateway=fields.gateway===undefined||fields.gateway.value===undefined?null:fields.gateway.value;
 if(typeof authenticate!=='function'||utilTypes.isProxy(authenticate)||utilTypes.isGeneratorFunction(authenticate)||gateway!==null&&(typeof gateway!=='object'||utilTypes.isProxy(gateway)))deny();
 return Object.freeze({authenticate,gateway});
}
export class TeeInferenceAccounts {
 #auth;#gateway;#busy=new Set();#ports=new Map();
 constructor(options){const {authenticate,gateway}=inferenceConfiguration(options);this.#auth=captureGateway(Object.freeze({authenticate:Function.prototype.bind.call(authenticate,this)}),['authenticate'],'TEE_PROTECTED_INFERENCE_REQUIRED');this.#gateway=gateway;}
 #port(method){for(const port of this.#ports.values())port.current();let port=this.#ports.get(method);if(!port){port=gatewayPort(this.#gateway,method);this.#ports.set(method,port);}port.current();return port;}
 async #call(session,request,action){
  // Freeze public intent before authentication can yield to the caller.
  try{request=Object.freeze(publicReply(request));}catch{throw Error('INFERENCE_ACCOUNT_CONSENT_REQUIRED');}
  if(!request||Object.keys(request).some(k=>!['providerId',...(action==='account.status'?[]:['consent'])].includes(k))||!providers.has(request.providerId)||action!=='account.status'&&request.consent!==true)throw Error('INFERENCE_ACCOUNT_CONSENT_REQUIRED');
  const port=this.#gateway&&request.providerId!=='bittensor'?this.#port('executeAccountOperation'):null;
  const caller=identity(await this.#auth.invoke('authenticate',session)),providerId=request.providerId;
  if(providerId==='bittensor'){
   if(action!=='account.status')throw Error('INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED');
   return {providerId,status:'coming-soon',connected:false,accountKind:null,existingAccountAvailable:false,embeddedEnrollmentAvailable:false,canPublish:false,canEarn:false,canTrade:false};
  }
  if(!this.#gateway){if(action!=='account.status')deny();return {providerId,status:'tee-setup-required',connected:false,accountKind:null,existingAccountAvailable:false,embeddedEnrollmentAvailable:false,canPublish:false,canEarn:false,canTrade:false};}
  port.current();
  const key=JSON.stringify([caller.accountId,caller.ownerDeviceId,providerId]);if(this.#busy.has(key))throw Error('INFERENCE_ACCOUNT_BUSY');this.#busy.add(key);let active=true;
  try{
   const command=Object.freeze({protocol:'imortal-inference-account-command-v1',providerId,action,consent:request.consent===true});
   const authorize=async()=>{
    if(!active)deny();const before=identity(await this.#auth.invoke('authenticate',session));if(!active||!same(caller,before))deny();
    const verified=await port.invoke('verifyCurrentChannel',caller,command);if(!active||verified!==true)deny();
    const after=identity(await this.#auth.invoke('authenticate',session));if(!active||!same(caller,after))deny();return true;
   };
   await authorize();
   const result=publicReply(await port.invoke('executeAccountOperation',caller,command,{authorize}));
   await authorize();
   if(!result||Object.keys(result).some(k=>!fields.has(k))||result.providerId!==providerId||!states.has(result.status)||typeof result.connected!=='boolean'||result.connected!==(result.status==='connected')||![null,'seller','inference-consumer'].includes(result.accountKind)||result.connected&&result.accountKind===null||['canPublish','canEarn','canTrade'].some(k=>result[k]!==false)||['existingAccountAvailable','embeddedEnrollmentAvailable'].some(k=>typeof result[k]!=='boolean')||Object.hasOwn(result,'remoteCredentialRevoked')&&result.remoteCredentialRevoked!==false)deny();
   return structuredClone(result);
  }catch(error){throw Error(publicErrorCode(error,accountErrors,'TEE_PROTECTED_INFERENCE_REQUIRED'));}
  finally{active=false;this.#busy.delete(key);}
 }
 async #opaqueOperation(session,reference,action,method,validate){
  if(typeof reference!=='string'||!/^[-A-Za-z0-9_:]{1,128}$/.test(reference))deny();
  if(!this.#gateway)deny();
  const port=this.#port(method);
  const caller=identity(await this.#auth.invoke('authenticate',session));
  port.current();
  const command=Object.freeze({protocol:'imortal-inference-reference-command-v1',action,reference});
  const key=JSON.stringify([caller.accountId,caller.ownerDeviceId,action,reference]);if(this.#busy.has(key))throw Error('INFERENCE_ACCOUNT_BUSY');this.#busy.add(key);let active=true;
  try{
   const authorize=async()=>{
    if(!active)deny();const before=identity(await this.#auth.invoke('authenticate',session));if(!active||!same(caller,before))deny();
    const verified=await port.invoke('verifyCurrentChannel',caller,command);if(!active||verified!==true)deny();
    const after=identity(await this.#auth.invoke('authenticate',session));if(!active||!same(caller,after))deny();return true;
   };
   await authorize();const result=publicReply(await port.invoke(method,caller,command,{authorize}));await authorize();
   if(!validate(result))deny();return structuredClone(result);
  }catch(error){throw Error(publicErrorCode(error,referenceErrors,'TEE_PROTECTED_INFERENCE_REQUIRED'));}
  finally{active=false;this.#busy.delete(key);}
 }
 collect(session,reference){return this.#opaqueOperation(session,reference,'analytics.collect','executeCollectionOperation',r=>r&&Object.keys(r).sort().join(',')==='collected,draftPrepared,externalPublication,holdingId,sold'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(r.holdingId??'')&&r.collected===true&&typeof r.draftPrepared==='boolean'&&r.externalPublication===false&&r.sold===false);}
 publish(session,reference){return this.#opaqueOperation(session,reference,'market.publish','executePublicationOperation',r=>r&&Object.keys(r).sort().join(',')==='offerId,paid,providerId,published,sold'&&r.providerId==='surplus'&&/^[-A-Za-z0-9_]{1,160}$/.test(r.offerId??'')&&r.published===true&&r.sold===false&&r.paid===false);}
 status(session,request){return this.#call(session,request,'account.status');}
 connect(session,request){return this.#call(session,request,'account.link');}
 create(session,request){return this.#call(session,request,'account.create');}
 disconnect(session,request){return this.#call(session,request,'account.disconnect');}
}
