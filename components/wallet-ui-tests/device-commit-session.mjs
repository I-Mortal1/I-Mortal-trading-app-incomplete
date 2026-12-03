import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {createProtectedDeviceLinking}=await import(new URL('protected-device-linking.mjs',root));
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),d='d'.repeat(64),now=Date.now();
const qr={protocolVersion:'1',challengeId:'one-use',accountId:'public-account',requestingDeviceId:'new-device',requestingDevicePublicKeyDigest:Buffer.alloc(32,1).toString('base64'),challengeNonce:Buffer.alloc(32,2).toString('base64'),intendedOperation:'USER_DEVICE_ENROLLMENT',createdAtUtc:new Date(now).toISOString(),expiresAtUtc:new Date(now+60000).toISOString()};
function fixture(stage='',change='account'){
 let altered=false,epoch=1,walletEnrollments=0,revocations=0;
 const current=()=>{if(altered&&change==='lost')return null;const s={account_ref:a,device_ref:b,key_fingerprint:c,authorization_epoch:epoch};if(altered)s[{account:'account_ref',device:'device_ref',key:'key_fingerprint',epoch:'authorization_epoch'}[change]]=change==='epoch'?epoch+1:d;return s;};
 const ports={native:{async prepareDeviceRequest(){return qr;},async approve(){return {opaque:'synthetic-local-proof'};}},authority:{async authenticate(){return current();},async listDevices(){return[{device_ref:d,label:'Recovery phone',platform:'Android',can_unlink:true}];},async verifyDeviceRequest(){return{challengeId:qr.challengeId,account_ref:a,device_ref:d,key_fingerprint:d,device_key_digest:qr.requestingDevicePublicKeyDigest,hardware_key_verified:true,new_device_possession_verified:true};},async linkDevice(){if(stage==='link')altered=true;return{account_ref:a,device_ref:d,challengeId:qr.challengeId,committed:true};},async revokeDevice(){epoch=2;revocations++;return{account_ref:a,device_ref:d,authorization_epoch:epoch,account_and_sessions_revoked:true,revocation_tombstone_retained:true};}},wallets:{async enrollRecoveryDevice(){walletEnrollments++;if(stage==='enroll')altered=true;return{account_ref:a,device_ref:d,all_supported_wallets_confirmed:true};},async revokeDeviceAuthority(){if(stage==='revoke')altered=true;return{account_ref:a,device_ref:d,authorization_epoch:2,all_wallet_and_recovery_authority_revoked:true,all_delegated_authority_revoked:true};}}};
 return {api:createProtectedDeviceLinking({...ports,clock:()=>now}),enrollments:()=>walletEnrollments,revocations:()=>revocations};
}
let cases=0;
for(const change of ['account','device','key','epoch','lost'])for(const stage of ['link','enroll','revoke']){
 const f=fixture(stage,change);await assert.rejects(stage==='revoke'?f.api.unlinkDevice(d):f.api.enrollDevice(qr));if(stage==='link')assert.equal(f.enrollments(),0,'session change after link commit blocks wallet enrollment');if(stage==='enroll')assert.equal(f.enrollments(),1,'completed wallet operation is not undone or retried');if(stage==='revoke')assert.equal(f.revocations(),1,'committed revocation is not rolled back or retried');cases++;
}
assert.equal((await fixture().api.enrollDevice(qr)).account_link_confirmed,true);assert.equal((await fixture().api.unlinkDevice(d)).all_authority_revoked,true);
console.log(`Passed ${cases} stale/lost commit-session cases and valid enrollment/revocation controls. Public synthetic receipts only; no real hardware or chain activity.`);
