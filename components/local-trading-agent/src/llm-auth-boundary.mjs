import {types as utilTypes} from 'node:util';
import {recognizedSecretText,recognizedSolanaKeypair} from './recognized-secret-text.mjs';
import {containsChatCredentialText} from '../../account-authentication-host/wwwroot/bankr-chat-intents.mjs';
// Models never receive identity-management capabilities. This is application
// enforcement, not a claim that a system prompt or keyword filter is sufficient.
const names=new Set(['agent_status','account_data','trade_status','market_search','market_history','prepare_agent','prepare_transaction']);
export function rejectAuthenticationCode(message){
 let recognized;try{recognized=recognizedSecretText(message);}catch{throw Error('CHAT_SECRET_REJECTED');}
 if(recognized||secretText.test(message)||/^\s*\d{6,8}\s*$/.test(message)||/\b(?:otp|totp|2fa|verification|recovery|email|login|authenticator)(?:[ _-]+code)?\s*(?:is|:|=)?\s*\d{6,8}\b/i.test(message))throw Error('CHAT_SECRET_REJECTED');
 return message;
}
// Reject active objects without invoking getters/proxy traps. Return a detached,
// frozen plan so later callbacks cannot alter already-validated tool authority.
function toolRecord(value,keys){
 if(!value||typeof value!=='object'||utilTypes.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw Error('CHAT_PLAN_INVALID');
 const entries=Object.getOwnPropertyDescriptors(value),own=Reflect.ownKeys(entries);
 if(own.length!==keys.length||own.some(k=>!keys.includes(k))||keys.some(k=>!Object.hasOwn(entries[k]??{},'value')))throw Error('CHAT_PLAN_INVALID');
 return Object.fromEntries(keys.map(k=>[k,entries[k].value]));
}
export function validateModelCalls(calls){
 if(!Array.isArray(calls)||utilTypes.isProxy(calls))throw Error('CHAT_PLAN_INVALID');
 const entries=Object.getOwnPropertyDescriptors(calls),length=entries.length.value;
 if(!Number.isInteger(length)||length<1||length>4||Reflect.ownKeys(entries).length!==length+1)throw Error('CHAT_PLAN_INVALID');
 const ids=new Set(),result=[];
 for(let i=0;i<length;i++){
  if(!Object.hasOwn(entries[i]??{},'value'))throw Error('CHAT_PLAN_INVALID');
  const call=toolRecord(entries[i].value,['type','id','function']);
  const fn=toolRecord(call.function,['name','arguments']);
  if(call.type!=='function'||typeof call.id!=='string'||!call.id||call.id.length>128||ids.has(call.id)||!names.has(fn.name)||typeof fn.arguments!=='string'||fn.arguments.length>4000)throw Error('CHAT_PLAN_INVALID');
  ids.add(call.id);result.push(Object.freeze({type:call.type,id:call.id,function:Object.freeze(fn)}));
 }
 return Object.freeze(result);
}
export function freezeToolDefinitions(value){
 if(value&&typeof value==='object'){for(const child of Object.values(value))freezeToolDefinitions(child);Object.freeze(value);}
 return value;
}
const privateField=/^(?:password|passcode|otp|totp|verificationcode|emailcode|recoverycode|privatekey|encryptedprivatekey|walletprivatekey|ownerprivatekey|signingprivatekey|secretkey|privatekeypem|privatekeyder|recipientpkcs8b64|ownerkey|seed|encryptedseed|seedphrase|recoveryphrase|mnemonic|secret|credential|credentials|apikey|apisecret|apitoken|authtoken|bearertoken|idtoken|clientsecret|accesstoken|refreshtoken|sessiontoken|authorization|cookie|setcookie|signerhandle|deviceproof|attestationproof|sessionproof|signingkey|databaseurl|connectionstring|applicationcredentials)$/;
// Provider-prefixed secrets and environment containers are never model data.
// Keep public references/fingerprints usable; this is redaction, not a secret
// detector or permission to pass arbitrary account/storage objects to a model.
const privateSuffix=/(?:password|passphrase|passcode|otp|totp|verificationcode|recoverycode|privatekey|privatekeypem|privatekeyder|apikey|apisecret|apitoken|authtoken|bearertoken|idtoken|secret|signingkey|accesskey|accesskeyid|secretaccesskey|accesstoken|refreshtoken|sessiontoken|credentials|authorization|cookie|signerhandle|deviceproof|attestationproof|sessionproof|connectionstring|databaseurl)$/;
const environmentField=/^(?:env|environment|environmentvariables|processenv|dotenv|googleapplicationcredentials)$/;
// Defense in depth only: private operative rules must also be absent from
// worker mounts/context and independently enforced outside the model runtime.
const privatePolicyField=/(?:internalpolicy|privatepolicy|policybundle|policyrules|policydecisiontrace|authorizationpolicy|signingpolicy|treasurypolicy|runtimepolicy|securitypolicy|policy|policies|policycontent|policycontents|policybody|policydocument|policyartifact|policyfile|policysource|policyconfig|policysnapshot)$/;
// Match the native reply boundary's complete/partial signing-material exclusions.
// Public verification identifiers are retained; these names are not a substitute
// for keeping private material and operative policy outside the worker process.
const privateSigningField=/^(?:encryptedkey|wrappedkey|sealedkey|keyblob|privatekeyblob|keybackup|keyciphertext|encryptedkeyblob|wrappedkeyblob|keymaterial|secretsharebytes)$/;
const privateSigningSuffix=/(?:keyshare|thresholdshare|secretshare|sharefragment|keyfragment|secretfragment|privatescalar|partialsignature|signatureshare|secretnonce|signingnonce|noncepair|presignature|presignaturesecret|dkgroundpackage)$/;
const secretText=/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\bbk_[a-z0-9_-]{12,}|\bBearer\s+[a-z0-9._~-]{12,}|\b(?:verification[ _-]?code|otp|password|private[ _-]?key|seed[ _-]?phrase)\s*[:=]\s*\S+/i;
export function publicToolData(value){
 let count=0,textSize=0;
 function copy(item,depth){
  if(++count>1500||depth>10)throw Error('CHAT_DATA_UNAVAILABLE');
  if(item===null||typeof item==='boolean')return item;
  if(typeof item==='number')return Number.isFinite(item)?item:null;
  if(typeof item==='string'){textSize+=item.length;if(textSize>18000)throw Error('CHAT_DATA_UNAVAILABLE');let recognized;try{recognized=recognizedSecretText(item);}catch{throw Error('CHAT_DATA_UNAVAILABLE');}if(secretText.test(item)||containsChatCredentialText(item)||recognized)throw Error('CHAT_DATA_UNAVAILABLE');return item;}
  if(item&&typeof item==='object'&&utilTypes.isProxy(item))throw Error('CHAT_DATA_UNAVAILABLE');
  if(Array.isArray(item)){
   const entries=Object.getOwnPropertyDescriptors(item),length=entries.length?.value;
   if(!Number.isSafeInteger(length)||length>200)throw Error('CHAT_DATA_UNAVAILABLE');
   const result=[];
   for(let i=0;i<length;i++){const entry=entries[i];if(!entry||!Object.hasOwn(entry,'value'))throw Error('CHAT_DATA_UNAVAILABLE');result.push(copy(entry.value,depth+1));}
   if(recognizedSolanaKeypair(result))throw Error('CHAT_DATA_UNAVAILABLE');
   return result;
  }
  if(!item||typeof item!=='object'||![Object.prototype,null].includes(Object.getPrototypeOf(item)))throw Error('CHAT_DATA_UNAVAILABLE');
  const descriptors=Object.getOwnPropertyDescriptors(item),kind=descriptors.kty;
  if(kind&&Object.hasOwn(kind,'value')&&(['RSA','EC','OKP'].includes(kind.value)&&Object.hasOwn(descriptors,'d')||kind.value==='oct'&&Object.hasOwn(descriptors,'k')))throw Error('CHAT_DATA_UNAVAILABLE');
  const result=Object.create(null);
  for(const [key,entry] of Object.entries(descriptors)){
   if(!entry.enumerable)continue;
   const normalized=key.normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g,'');
   const originalKeyContainer=['device','owner','registration'].some(role=>normalized.includes(role))&&normalized.includes('key')&&['encrypted','wrapped','sealed','blob','backup','ciphertext','share','export'].some(kind=>normalized.includes(kind));
   if(privateField.test(normalized)||privateSuffix.test(normalized)||environmentField.test(normalized)||privatePolicyField.test(normalized)||privateSigningField.test(normalized)||privateSigningSuffix.test(normalized)||originalKeyContainer)continue;
   textSize+=key.length;if(textSize>18000)throw Error('CHAT_DATA_UNAVAILABLE');
   if(!Object.hasOwn(entry,'value')||['__proto__','constructor','prototype'].includes(key))throw Error('CHAT_DATA_UNAVAILABLE');
   if(entry.value!==undefined)result[key]=copy(entry.value,depth+1);
  }
  return result;
 }
 const result=copy(value,0);
 if(JSON.stringify(result).length>18000)throw Error('CHAT_DATA_UNAVAILABLE');
 return result;
}

// Call only after bounded canonical JSON decoding and role/schema validation.
// Reuse at receiver and transport boundaries, before inspection or credentials.
export function validateModelMessageData(message){
 if(message.content!==null)publicToolData(message.content);
 if(message.role==='user')rejectAuthenticationCode(message.content);
 if(message.tool_calls!==undefined){
  for(const call of validateModelCalls(message.tool_calls)){
   const args=JSON.parse(call.function.arguments);
   if(JSON.stringify(args)!==call.function.arguments||JSON.stringify(publicToolData(args))!==call.function.arguments)throw Error('CHAT_DATA_UNAVAILABLE');
  }
 }
 if(message.role==='tool'){
  const decoded=JSON.parse(message.content);
  if(JSON.stringify(decoded)!==message.content||JSON.stringify(publicToolData(decoded))!==message.content)throw Error('CHAT_DATA_UNAVAILABLE');
 }
}
