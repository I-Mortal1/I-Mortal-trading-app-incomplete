import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {createProtectedDeviceLinking}=await import(new URL('protected-device-linking.mjs',root));
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),d='d'.repeat(64),now=Date.now();
const qr={protocolVersion:'1',challengeId:'one-use',accountId:'public-account',requestingDeviceId:'new-device',requestingDevicePublicKeyDigest:Buffer.alloc(32,1).toString('base64'),challengeNonce:Buffer.alloc(32,2).toString('base64'),intendedOperation:'USER_DEVICE_ENROLLMENT',createdAtUtc:new Date(now).toISOString(),expiresAtUtc:new Date(now+60000).toISOString()};
let mode='',time=now,calls=[];
const native={async prepareDeviceRequest(){return qr;},async approve({action}){calls.push(action);if(mode==='cancel')throw Error();if(mode==='expired')time+=61000;return {opaque:'native-proof'};}};
const authority={async authenticate(){return {account_ref:a,device_ref:b,key_fingerprint:c,authorization_epoch:calls.includes('revoke')?2:1};},async listDevices(){return [{device_ref:d,label:'Linked phone',platform:'Android',can_unlink:true}];},async verifyDeviceRequest(){return {challengeId:qr.challengeId,account_ref:mode==='wrong-account'?b:a,device_ref:d,key_fingerprint:mode==='copied-key'?c:d,device_key_digest:qr.requestingDevicePublicKeyDigest,hardware_key_verified:true,new_device_possession_verified:true};},async linkDevice(){calls.push('link');return {account_ref:a,device_ref:d,challengeId:qr.challengeId,committed:true};},async revokeDevice(){calls.push('revoke');return {account_ref:a,device_ref:d,authorization_epoch:2,account_and_sessions_revoked:true,revocation_tombstone_retained:true};}};
const wallets={async enrollRecoveryDevice(){return {account_ref:a,device_ref:d,all_supported_wallets_confirmed:mode!=='pending'};},async revokeDeviceAuthority(receipt){assert.equal(receipt.authorization_epoch,2);calls.push('wallet-revoke');return {account_ref:a,device_ref:d,authorization_epoch:mode==='stale'?1:2,all_wallet_and_recovery_authority_revoked:mode!=='pending',all_delegated_authority_revoked:true};}};
const api=createProtectedDeviceLinking({native,authority,wallets,clock:()=>time});
assert.deepEqual(await api.createDeviceRequest(),qr);
assert.equal((await api.enrollDevice(qr)).account_link_confirmed,true);
for(const bad of ['wrong-account','copied-key','cancel','expired','pending']){mode=bad;time=now;calls=[];await assert.rejects(api.enrollDevice(qr));if(bad!=='pending')assert.ok(!calls.includes('link'));}
mode='';time=now;calls=[];assert.equal((await api.unlinkDevice(d)).all_authority_revoked,true);assert.deepEqual(calls,['unlink-device','revoke','wallet-revoke']);
for(const bad of ['pending','stale','cancel']){mode=bad;calls=[];await assert.rejects(api.unlinkDevice(d));}
await assert.rejects(api.unlinkDevice(b));const abort=new AbortController();abort.abort();await assert.rejects(api.unlinkDevice(d,{signal:abort.signal}));
assert.throws(()=>createProtectedDeviceLinking({native:{},authority,wallets}));console.log('Protected device linking: enrollment, distinct key, account binding, approval, expiry, revocation order, stale/partial evidence and cancellation passed (synthetic ports).');
// Exercise the actual popup against the adapter, not a second UI-only mock.
const {JSDOM}=await import('jsdom');const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
mode='';calls=[];const dom=new JSDOM('<button data-device-manager>Devices</button>',{url:'https://example.test'}),w=dom.window;
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
mountDeviceManager(w.document,api);w.document.querySelector('[data-device-manager]').click();await new Promise(r=>setTimeout(r,10));
w.document.querySelector('[data-unlink]').click();await new Promise(r=>setTimeout(r,10));assert.deepEqual(calls,['unlink-device','revoke','wallet-revoke']);assert.match(w.document.querySelector('[data-status]').textContent,/authority has been revoked/);w.close();console.log('Popup → protected adapter → secure approval → account revocation → wallet revocation integration passed.');
// Local secure approval is not permission to use a now-revoked session.
let stale=false,revokes=0;const changingNative={...native,async approve(){stale=true;return {opaque:'approved'};}};const changingAuthority={...authority,async authenticate(){return {account_ref:a,device_ref:b,key_fingerprint:c,authorization_epoch:stale?2:1};},async revokeDevice(){revokes++;throw Error();}};const changing=createProtectedDeviceLinking({native:changingNative,authority:changingAuthority,wallets,clock:()=>now});await assert.rejects(changing.unlinkDevice(d));assert.equal(revokes,0);console.log('Unlink revalidates device session/epoch after secure approval and before revocation commit.');

let listEpoch=1;
const listAuthority={...authority,async authenticate(){return {account_ref:a,device_ref:b,key_fingerprint:c,authorization_epoch:listEpoch};},async listDevices(){listEpoch++;return [];}};
const listApi=createProtectedDeviceLinking({native,authority:listAuthority,wallets,clock:()=>now});
await assert.rejects(listApi.listDevices());
console.log('Linked-device list rejects authority revoked while the list was loading.');
