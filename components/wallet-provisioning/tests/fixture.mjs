// Software-only test composition. Never imported by production exports.
import {generateKeyPairSync,randomBytes,randomUUID,createHash,createHmac,sign,verify,createCipheriv,createDecipheriv} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';import {join} from 'node:path';import {tmpdir} from 'node:os';
import {createProvisioningWorkload} from '../src/workload.mjs';
import {createWalletProvisioningService} from '../src/service.mjs';
import {SealedWalletStore} from '../src/store.mjs';
import {canonical,digest,PURPOSE} from '../src/contract.mjs';
export function fixture(){
 const dir=mkdtempSync(join(tmpdir(),'imortal-sealed-wallet-')),path=join(dir,'wallets.sqlite'),store=new SealedWalletStore(path),device=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),issuer=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),kek=randomBytes(32),indexKey=randomBytes(32);
 const caller={accountId:'registered-account',deviceId:'registered-device'},fingerprint=createHash('sha256').update(device.publicKey.export({type:'spki',format:'der'})).digest('hex');
 let now=100000,activeCaller=caller,allowed=true,capable=true,wrapCalls=0,attestation=true,result,lastBinding,lastSlot,dekReference;
 const issued=new Map(),consumed=new Set();
 const bytes=value=>Buffer.from(canonical(value));
 const root={
  authorize:async(who,networkSet)=>{
   if(who.accountId!==caller.accountId||who.deviceId!==caller.deviceId||!allowed)throw Error('REGISTERED_DEVICE_AUTHORIZATION_REQUIRED');
   lastSlot=createHmac('sha256',indexKey).update(canonical({caller,networkSet})).digest('hex');
   const binding={version:1,purpose:PURPOSE,custodyLocation:'registered-device',requestId:randomUUID(),accountId:caller.accountId,deviceId:caller.deviceId,deviceKeyFingerprint:fingerprint,wrappingKeyReference:'hardware-wallet-wrapping-key',networkSet,policyDigest:'a'.repeat(64),workloadDigest:'b'.repeat(64),storageSlot:lastSlot,issuedAt:now,expiresAt:now+60000,nonce:randomBytes(32).toString('base64url')};
   issued.set(digest(binding),sign('sha256',bytes(binding),device.privateKey));lastBinding=binding;return {binding,slot:lastSlot};
  },
  verifyCurrent:async binding=>allowed&&binding.deviceKeyFingerprint===fingerprint&&now>=binding.issuedAt&&now<binding.expiresAt&&!!issued.get(digest(binding))&&verify('sha256',bytes(binding),device.publicKey,issued.get(digest(binding))),
  executeInVerifiedTee:async(binding,work)=>{if(!await root.verifyCurrent(binding)||consumed.has(digest(binding)))throw Error('TEE_DENIED');consumed.add(digest(binding));return work();},
  attestSealedResult:async(binding,resultDigest)=>{if(!attestation)throw Error('TEE_ATTESTATION_UNAVAILABLE');return sign('sha256',bytes({bindingDigest:digest(binding),resultDigest}),issuer.privateKey).toString('base64');},
  verifySealedResult:async(binding,value)=>{const {receipt,...unsigned}=value;return await root.verifyCurrent(binding)&&verify('sha256',bytes({bindingDigest:digest(binding),resultDigest:digest(unsigned)}),issuer.publicKey,Buffer.from(receipt,'base64'));}
 };
 const hardwareSealer={
  requireDeviceBoundCapability:async binding=>capable&&binding.deviceKeyFingerprint===fingerprint&&binding.wrappingKeyReference==='hardware-wallet-wrapping-key',
  wrapDataKey:async(dek,binding)=>{wrapCalls++;dekReference=dek;const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',kek,iv);cipher.setAAD(bytes(binding));return Buffer.concat([iv,cipher.update(dek),cipher.final(),cipher.getAuthTag()]);}
 };
 const workload=createProvisioningWorkload({root,hardwareSealer,clock:()=>now});
 const capture={provision:async binding=>{result=await workload.provision(binding);return result;}};
 const auth=async()=>activeCaller;
 const service=createWalletProvisioningService({authenticateNativeCaller:auth,root,workload:capture,store,clock:()=>now});
 return {dir,path,store,root,workload,hardwareSealer,service,caller,fingerprint,auth,capture,clock:()=>now,result:()=>result,binding:()=>lastBinding,slot:()=>lastSlot,wraps:()=>wrapCalls,dek:()=>dekReference,setAllowed:value=>allowed=value,setCapable:value=>capable=value,setAttestation:value=>attestation=value,advance:value=>now+=value,setCaller:value=>activeCaller=value,
  decrypt:()=>{const wrapped=Buffer.from(result.sealed.wrappedDataKey,'base64'),unwrapper=createDecipheriv('aes-256-gcm',kek,wrapped.subarray(0,12));unwrapper.setAAD(bytes(lastBinding));unwrapper.setAuthTag(wrapped.subarray(-16));const dek=Buffer.concat([unwrapper.update(wrapped.subarray(12,-16)),unwrapper.final()]);try{const decryptor=createDecipheriv('aes-256-gcm',dek,Buffer.from(result.sealed.iv,'base64'));decryptor.setAAD(Buffer.from(result.bindingDigest,'hex'));decryptor.setAuthTag(Buffer.from(result.sealed.tag,'base64'));return Buffer.concat([decryptor.update(Buffer.from(result.sealed.ciphertext,'base64')),decryptor.final()]);}finally{dek.fill(0);}},
  close:()=>{store.close();kek.fill(0);indexKey.fill(0);rmSync(dir,{recursive:true,force:true});}
 };
}
