// Synthetic metadata only; no device keys, account service or network.
import assert from 'node:assert/strict';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url),{createProtectedDeviceLinking}=await import(new URL('protected-device-linking.mjs',root));
const h=n=>String(n).repeat(64),now=1700000000000,qr={protocolVersion:'1',challengeId:'one-use',accountId:'public-account',requestingDeviceId:'new-device',requestingDevicePublicKeyDigest:Buffer.alloc(32,1).toString('base64'),challengeNonce:Buffer.alloc(32,2).toString('base64'),intendedOperation:'USER_DEVICE_ENROLLMENT',createdAtUtc:new Date(now).toISOString(),expiresAtUtc:new Date(now+60000).toISOString()};
function fixture(stage,kind){
 let committed=false,linked=false,forwards=0,reads=0;
 const records={verified:{challengeId:qr.challengeId,account_ref:h(1),device_ref:h(4),key_fingerprint:h(4),device_key_digest:qr.requestingDevicePublicKeyDigest,hardware_key_verified:true,new_device_possession_verified:true},linked:{account_ref:h(1),device_ref:h(4),challengeId:qr.challengeId,committed:true},permission:{account_ref:h(1),device_ref:h(4),all_supported_wallets_confirmed:true},revoked:{account_ref:h(1),device_ref:h(4),authorization_epoch:2,account_and_sessions_revoked:true,revocation_tombstone_retained:true},result:{account_ref:h(1),device_ref:h(4),authorization_epoch:2,all_wallet_and_recovery_authority_revoked:true,all_delegated_authority_revoked:true}};
 if(kind==='enumerable')records[stage].encrypted_private_key='SYNTHETIC_NEVER_FORWARD';
 if(kind==='hidden')Object.defineProperty(records[stage],'encrypted_private_key',{value:'SYNTHETIC_NEVER_FORWARD'});
 if(kind==='symbol')records[stage][Symbol('secret')]='SYNTHETIC_NEVER_FORWARD';
 if(kind==='accessor')Object.defineProperty(records[stage],'account_ref',{get(){throw Error('ACCESSOR_MUST_NOT_RUN');}});
 if(kind==='proxy')records[stage]=new Proxy(records[stage],{get(_target,key){if(key==='then')return undefined;reads++;throw Error('PROVIDER_GET_MUST_NOT_RUN');}});
 const native={async prepareDeviceRequest(){return qr;},async approve({target,action}){if(stage==='verified-mutation')records.verified.device_ref=h(9);if(action==='unlink-device')assert(Object.isFrozen(target));return{opaque:true};}};
 const authority={async authenticate(){if(linked&&stage==='linked-mutation')records.linked.device_ref=h(9);return{account_ref:h(1),device_ref:h(2),key_fingerprint:h(3),authorization_epoch:committed?(stage==='epoch-mutation'?3:2):1};},async listDevices(){return[{device_ref:h(4),label:'Recovery device',platform:'Android',can_unlink:true}];},async verifyDeviceRequest(){return records.verified;},async linkDevice(s,q,verified){forwards++;assert.equal(verified.device_ref,h(4));assert(Object.isFrozen(verified));linked=true;return records.linked;},async revokeDevice(){committed=true;return records.revoked;}};
 const wallets={async enrollRecoveryDevice(s,record){forwards++;assert.equal(record.device_ref,h(4));assert(Object.isFrozen(record));return records.permission;},async revokeDeviceAuthority(record){forwards++;assert(Object.isFrozen(record));if(stage==='epoch-mutation'){records.revoked.authorization_epoch=3;return{...records.result,authorization_epoch:3};}return records.result;}};
 return{api:createProtectedDeviceLinking({native,authority,wallets,clock:()=>now}),forwards:()=>forwards,reads:()=>reads};
}
let cases=0;
for(const stage of ['verified','linked','permission','revoked','result'])for(const kind of ['enumerable','hidden','symbol','accessor']){
 const f=fixture(stage,kind);await assert.rejects(stage==='revoked'||stage==='result'?f.api.unlinkDevice(h(4)):f.api.enrollDevice(qr),/PUBLIC_DEVICE_OPERATION_FIELDS_REQUIRED/);
 if(stage==='verified')assert.equal(f.forwards(),0);
 if(stage==='linked'||stage==='revoked')assert.equal(f.forwards(),stage==='linked'?1:0);
 cases++;
}
for(const stage of ['verified-mutation','linked-mutation']){const f=fixture(stage);assert.equal((await f.api.enrollDevice(qr)).account_link_confirmed,true);cases++;}
{const f=fixture('valid');assert.equal((await f.api.unlinkDevice(h(4))).all_authority_revoked,true);cases++;}
{const f=fixture('epoch-mutation');await assert.rejects(f.api.unlinkDevice(h(4)),/WALLET_REVOCATION_BINDING_FAILED/);cases++;}
for(const stage of ['verified','linked','permission','revoked','result']){
 const f=fixture(stage,'proxy');
 const result=await (stage==='revoked'||stage==='result'?f.api.unlinkDevice(h(4)):f.api.enrollDevice(qr));
 assert.equal(stage==='revoked'||stage==='result'?result.all_authority_revoked:result.account_link_confirmed,true);
 assert.equal(f.reads(),0);cases++;
}
console.log(`Passed ${cases} device public-field, immutable-forwarding and revocation-epoch cases. Synthetic providers only.`);
