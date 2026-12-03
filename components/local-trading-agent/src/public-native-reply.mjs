import {types as utilTypes} from 'node:util';
import {recognizedSecretText,recognizedSolanaKeypair} from './recognized-secret-text.mjs';
import {containsChatCredentialText} from '../../account-authentication-host/wwwroot/bankr-chat-intents.mjs';
import {tradingReplyEnvelope} from '../../account-authentication-host/wwwroot/trading-reply-envelope.mjs';
import {allowsTradingResult,tradingResultConnectionScope} from '../../account-authentication-host/wwwroot/trading-result-policy.mjs';
export function publicTradingReply(value,channel,expectedId,method,payload){
 const snapshot=snapshotPublicReply(value,channel==='imortal.agent.v1');
 const envelope=tradingReplyEnvelope(snapshot,channel,expectedId);
 if(!envelope)throw Error('NATIVE_PUBLIC_REPLY_REQUIRED');
 if(envelope.ok){
  const scope=tradingResultConnectionScope(method,payload);
  if(scope===null||!allowsTradingResult(method,envelope.result,scope))throw Error('NATIVE_PUBLIC_REPLY_REQUIRED');
 }
 return envelope;
}
const secretReplyFields=new Set(['privatekey','encryptedprivatekey','walletprivatekey','signingprivatekey',
 'encryptedkey','wrappedkey','sealedkey','keyblob','privatekeyblob','keybackup','keyciphertext','encryptedkeyblob','wrappedkeyblob','keymaterial',
 'secretkey','seed','encryptedseed','seedphrase','recoveryphrase','mnemonic','apikey','apisecret',
 'clientsecret','password','smtppassword','accesstoken','refreshtoken','credentials','privatekeypem','apitoken','authtoken','bearertoken','idtoken','sessiontoken','tradingsession','passphrase','privatekeyder','ownerprivatekey','ownerkey','signerhandle','signingkey','databaseurl','connectionstring','applicationcredentials','env','environment','environmentvariables','processenv','dotenv','googleapplicationcredentials','dkgroundpackage','keyfragment','keyshare','noncepair','partialsignature','presignature','presignaturesecret','privatekeyshare','privatescalar','secretfragment','secretnonce','secretshare','secretsharebytes','sharefragment','signatureshare','signingkeyshare','signingnonce','taskkeyshare','thresholdkeyshare','thresholdshare']);
const secretReplySuffix=/(?:password|passphrase|passcode|otp|totp|verificationcode|recoverycode|privatekey|privatekeypem|privatekeyder|apikey|apisecret|apitoken|authtoken|bearertoken|idtoken|secret|signingkey|accesskey|accesskeyid|secretaccesskey|accesstoken|refreshtoken|sessiontoken|tradingsession|credentials|cookie|signerhandle|deviceproof|attestationproof|sessionproof|connectionstring|databaseurl|keyshare|thresholdshare|secretshare|sharefragment|keyfragment|secretfragment|privatescalar|partialsignature|signatureshare|secretnonce|signingnonce|noncepair|presignature|presignaturesecret|dkgroundpackage|policy|policies|policycontent|policycontents|policybody|policydocument|policyrules|policydecisiontrace|policyartifact|policybundle|policyfile|policysource|policyconfig|policysnapshot)$/;
// Snapshot plain wire data without invoking getters/toJSON or exporting native
// key/buffer objects. This is defense in depth, not arbitrary-secret detection.
const privateAgentFields=new Set(['credentialref','credentialbindingref','keyref','keyhandle',
 'keyversionref','signerref','vaultref','tokenref','setupref','oauthstate','authorizationcode']);

export function publicReply(value){
 return snapshotPublicReply(value,false);
}

function snapshotPublicReply(value,agentFacing){
 let nodes=0,textBytes=0;const active=new Set();
 const fail=()=>{throw Error('NATIVE_PUBLIC_REPLY_REQUIRED');};
 function copy(item,depth){
  if(++nodes>20000||depth>32)fail();
  if(item===null||typeof item==='boolean')return item;
  if(typeof item==='number'){if(!Number.isFinite(item))fail();return item;}
  if(typeof item==='string'){
   textBytes+=Buffer.byteLength(item);
   if(textBytes>262000||/-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/.test(item.replace(/\\[rn]/g,'\n')))fail();
   try{if(containsChatCredentialText(item)||recognizedSecretText(item))fail();}catch{fail();}
   return item;
  }
  if(typeof item!=='object'||active.has(item)||utilTypes.isProxy(item))fail();
  const array=Array.isArray(item),proto=Object.getPrototypeOf(item);
  if(array?proto!==Array.prototype:proto!==Object.prototype&&proto!==null)fail();
  if(array&&item.length>20000)fail();
  const descriptors=Object.getOwnPropertyDescriptors(item),out=array?[]:Object.create(null);
  // Native wire arrays must be dense. Do not silently erase holes or custom
  // properties when building a new array for JSON serialization.
  if(array&&Reflect.ownKeys(descriptors).length!==item.length+1)fail();
  const kind=descriptors.kty;
  if(kind&&Object.hasOwn(kind,'value')&&(['RSA','EC','OKP'].includes(kind.value)&&Object.hasOwn(descriptors,'d')||kind.value==='oct'&&Object.hasOwn(descriptors,'k')))fail();
  active.add(item);
  for(const key of Reflect.ownKeys(descriptors)){
   if(typeof key!=='string')fail();
   textBytes+=Buffer.byteLength(key);if(textBytes>262000)fail();
   const entry=descriptors[key];if(!Object.hasOwn(entry,'value'))fail();
   if(array&&key==='length')continue;
   if(array&&(!/^(?:0|[1-9]\d*)$/.test(key)||Number(key)>=item.length)||!entry.enumerable)fail();
   const normalized=key.normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g,'');
   // Public mandatory denial flag is not private material or export authority.
   const ownerExportDenied=normalized==='ownerprivatekeyexportallowed'&&entry.value===false;
   if(!ownerExportDenied&&['device','owner','registration'].some(role=>normalized.includes(role))&&normalized.includes('key')&&['encrypted','wrapped','sealed','blob','backup','ciphertext','share','export'].some(kind=>normalized.includes(kind)))fail();
   if(secretReplyFields.has(normalized)||secretReplySuffix.test(normalized)
      ||agentFacing&&privateAgentFields.has(normalized))fail();
   if(entry.value===undefined&&!array)continue;
   Object.defineProperty(out,key,{value:copy(entry.value,depth+1),enumerable:true,writable:true,configurable:true});
  }
  if(array&&recognizedSolanaKeypair(out))fail();
  active.delete(item);return out;
 }
 const result=copy(value,0);
 if(Buffer.byteLength(JSON.stringify(result))>262000)fail();
 return result;
}
