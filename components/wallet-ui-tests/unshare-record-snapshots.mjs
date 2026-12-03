// No real keys, revocations, transactions or provider connections.
import assert from 'node:assert/strict';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {createSharedDeviceRevocation}=await import(new URL('shared-device-revocation.mjs',root));
const h=n=>String(n).repeat(64);
function fixture(mode){
 let committed=false,finalEpoch=2;
 const receipt={account_ref:h(1),device_ref:h(4),relationship_ref:h(3),revocation_ref:h(5),relationship_revision:1,authorization_epoch:2,all_shared_administrative_sessions_revoked:true,shared_recovery_authority_revoked:true,revocation_tombstone_retained:true};
 const authority={async authenticate(){return{account_ref:h(1),device_ref:h(2),key_fingerprint:h(3),authorization_epoch:committed?finalEpoch:1};},async verifySharedRevocation(){return{account_ref:h(1),original_device_ref:h(2),relationship_ref:h(3),device_ref:h(4),revocation_ref:h(5),relationship_revision:1,original_device_verified:true,supported_contract_revocation_verified:true,withdrawal_policy_preserved:true};},async revokeSharedDevice(session,target){assert.equal(target.device_ref,h(4));assert.equal(target.revocation_ref,h(5));committed=true;return receipt;}};
 const native={async approve({target}){assert(Object.isFrozen(target));if(mode==='target-mutation')assert.throws(()=>{target.device_ref=h(9);},TypeError);return{opaque:true};}};
 const wallets={async revokeSharedDeviceAuthority(record){assert(Object.isFrozen(record));
  if(mode==='receipt-reference')receipt.revocation_ref=h(9);
  if(mode==='epoch-mutation'){receipt.authorization_epoch=3;finalEpoch=3;}
  assert.equal(record.revocation_ref,h(5));assert.equal(record.authorization_epoch,2);
  return{account_ref:h(1),relationship_ref:h(3),device_ref:h(4),revocation_ref:mode==='wrong-result'?h(9):h(5),authorization_epoch:2,all_onchain_administrative_authority_revoked:true,all_delegated_authority_revoked:true,contract_finality_verified:true,withdrawal_policy_preserved:true};}};
 return{receipt,native,authority,wallets,run:()=>createSharedDeviceRevocation({native,authority,wallets}).unshareDevice(h(3),h(4))};
}
let cases=0;
for(const mode of ['valid','target-mutation','receipt-reference']){assert.equal((await fixture(mode).run()).all_shared_authority_revoked,true);cases++;}
for(const mode of ['epoch-mutation','wrong-result']){await assert.rejects(fixture(mode).run(),mode==='epoch-mutation'?/CURRENT_POST_REVOCATION_SESSION_REQUIRED/:/SHARED_CONTRACT_REVOCATION_NOT_CONFIRMED/);cases++;}
for(const mode of ['hidden','symbol','accessor']){
 const f=fixture(mode);
 if(mode==='hidden')Object.defineProperty(f.receipt,'encrypted_private_key',{value:'SYNTHETIC'});
 if(mode==='symbol')f.receipt[Symbol('secret')]='SYNTHETIC';
 if(mode==='accessor')Object.defineProperty(f.receipt,'account_ref',{get(){throw Error('ACCESSOR_MUST_NOT_RUN');}});
 await assert.rejects(f.run(),/PUBLIC_SHARED_REVOCATION_RECEIPT_REQUIRED/);cases++;
}
{
 const f=fixture('valid');let reads=0;
 for(const [port,names]of[[f.authority,['authenticate','verifySharedRevocation','revokeSharedDevice']],[f.wallets,['revokeSharedDeviceAuthority']]]){
  for(const name of names){const original=port[name];port[name]=async(...args)=>new Proxy(await original.apply(port,args),{get(_target,key){if(key==='then')return undefined;reads++;throw Error('PROVIDER_GET_MUST_NOT_RUN');}});}
 }
 assert.equal((await f.run()).all_shared_authority_revoked,true);assert.equal(reads,0);cases++;
}
console.log(`Passed ${cases} unshare immutable-target, receipt snapshot, epoch mutation and closed-metadata cases. Synthetic providers only.`);
