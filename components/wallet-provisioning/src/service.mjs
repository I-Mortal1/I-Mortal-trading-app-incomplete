import {publicAddresses} from './addresses.mjs';
import {provisioningBinding,requireFresh,digest,ID} from './contract.mjs';
const keys=['ethereum','solana','bitcoin'];
function publicResult(result,binding){
 if(!result||result.version!==1||result.bindingDigest!==digest(binding)||typeof result.receipt!=='string'||!result.receipt||Object.keys(result).sort().join(',')!=='addresses,bindingDigest,publicKeys,receipt,sealed,version')throw Error('INVALID_SEALED_WALLET_RESULT');
 if(!result.publicKeys||Object.keys(result.publicKeys).length!==3||!keys.every(key=>typeof result.publicKeys[key]==='string'&&/^[a-f0-9]+$/.test(result.publicKeys[key])&&result.publicKeys[key].length===(key==='solana'?64:66)))throw Error('INVALID_SEALED_WALLET_RESULT');
 if(result.publicKeys.ethereum===result.publicKeys.bitcoin)throw Error('CROSS_CHAIN_KEY_REUSE_FORBIDDEN');
 const addresses=publicAddresses(Object.fromEntries(keys.map(key=>[key,Uint8Array.from(Buffer.from(result.publicKeys[key],'hex'))])),binding.networkSet);
 if(!result.addresses||Object.keys(result.addresses).length!==3||!keys.every(key=>addresses[key]===result.addresses[key]))throw Error('INVALID_SEALED_WALLET_RESULT');
 const sealed=result.sealed;
 if(!sealed||Object.keys(sealed).sort().join(',')!=='algorithm,ciphertext,iv,tag,wrappedDataKey'||sealed.algorithm!=='AES-256-GCM'||typeof sealed.iv!=='string'||Buffer.from(sealed.iv,'base64').length!==12||typeof sealed.tag!=='string'||Buffer.from(sealed.tag,'base64').length!==16||typeof sealed.ciphertext!=='string'||sealed.ciphertext.length>131072||Buffer.from(sealed.ciphertext,'base64').length<96||typeof sealed.wrappedDataKey!=='string'||Buffer.from(sealed.wrappedDataKey,'base64').length<32||sealed.wrappedDataKey.length>21848)throw Error('INVALID_SEALED_WALLET_RESULT');
 // Public response allowlist: no key material, ciphertext, wrapping reference,
 // account/device claims, attestation receipt or provider object escapes here.
 return Object.freeze({version:1,networkSet:binding.networkSet,addresses,accountType:'chain-key-addresses',canTransact:false});
}
export class UnavailableProvisioningRoot{
 async authorize(){throw Error('PROVISIONING_TEE_BACKEND_REQUIRED');}
 async verifyCurrent(){return false;}
 async verifySealedResult(){return false;}
}
export function createWalletProvisioningService({authenticateNativeCaller,root=new UnavailableProvisioningRoot(),workload,store,clock}){
 if(typeof clock!=='function'||typeof authenticateNativeCaller!=='function'||!workload?.provision||['reserve','commit','markUncertain','read'].some(name=>typeof store?.[name]!=='function'))throw Error('PROVISIONING_DEPENDENCIES_REQUIRED');
 async function current(binding,caller){requireFresh(binding,clock());if(binding.accountId!==caller.accountId||binding.deviceId!==caller.deviceId||await root.verifyCurrent(binding,caller)!==true)throw Error('REGISTERED_DEVICE_AUTHORIZATION_REQUIRED');}
 return Object.freeze({async provision(session,request){
  if(!request||Object.getPrototypeOf(request)!==Object.prototype||Object.keys(request).join(',')!=='networkSet'||!['mainnet','testnet'].includes(request.networkSet))throw Error('INVALID_PROVISIONING_REQUEST');
  const networkSet=request.networkSet;
  const caller=Object.freeze(structuredClone(await authenticateNativeCaller(session)));
  if(!caller||typeof caller.accountId!=='string'||typeof caller.deviceId!=='string'||!ID.test(caller.accountId)||!ID.test(caller.deviceId))throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
  // authorize must prove fresh possession of the separate authentication key, exact
  // approved policy/workload and the hardware wrapping key's ownership. It must
  // deny while the parent broker contract disables operational provisioning.
  const authorized=await root.authorize(caller,networkSet),binding=provisioningBinding(authorized?.binding);
  const slot=binding.storageSlot;
  if(binding.networkSet!==networkSet||slot!==authorized.slot)throw Error('REGISTERED_DEVICE_AUTHORIZATION_REQUIRED');
  await current(binding,caller);
  const previous=await store.read(slot);
  if(previous)throw Error('WALLET_ALREADY_PROVISIONED_OR_REQUIRES_RECOVERY');
  await store.reserve(slot,binding);
  try{
   const result=structuredClone(await workload.provision(binding));
   const response=publicResult(result,binding);
   await current(binding,caller);
   if(await root.verifySealedResult(binding,result,slot)!==true)throw Error('PROVISIONING_ATTESTATION_REQUIRED');
   // Reauthenticate after provider latency. A changed user/device cannot publish
   // a result or commit a bundle under the previous account.
   const latest=await authenticateNativeCaller(session);
   if(latest?.accountId!==caller.accountId||latest?.deviceId!==caller.deviceId)throw Error('AUTHENTICATED_NATIVE_SESSION_REQUIRED');
   await current(binding,caller);await store.commit(slot,binding,result);
   return response;
  }catch{
   try{await store.markUncertain(slot,binding);}catch{}throw Error('WALLET_PROVISIONING_REQUIRES_RECOVERY');
  }
 }});
}
