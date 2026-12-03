import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {snapshotChallenge,drawChallenge}=await import(new URL('qr-challenge.mjs',root));
const {snapshotHostPairingRequest,drawHostPairingRequest,createHostDevicePairing}=await import(new URL('host-device-pairing.mjs',root));
const {snapshotSharedCustodyRequest,drawSharedCustodyRequest,createSharedCustodyLinking}=await import(new URL('shared-custody-linking.mjs',root));
const {createProtectedDeviceLinking}=await import(new URL('protected-device-linking.mjs',root));
const {publicDataJson}=await import(new URL('device-operation-guard.mjs',root));
const {automaticQrVerification}=await import(new URL('automatic-qr-verification.mjs',root));
const now=Date.now(),h=n=>String(n).repeat(64);
const challenge={protocolVersion:'1',challengeId:'one-use',accountId:'public-account',requestingDeviceId:'new-device',requestingDevicePublicKeyDigest:Buffer.alloc(32,1).toString('base64'),challengeNonce:Buffer.alloc(32,2).toString('base64'),intendedOperation:'USER_DEVICE_ENROLLMENT',createdAtUtc:new Date(now).toISOString(),expiresAtUtc:new Date(now+60000).toISOString()};
const host={protocol:'imortal-host-device-pairing-v1',request_ref:h(1),host_ref:h(2),host_channel_fingerprint:h(3),nonce:h(4),created_at:now,expires_at:now+60000};
const shared={protocol:'imortal-shared-custody-proposal-v1',request_ref:h(1),proposer_account_ref:h(2),proposer_device_ref:h(3),wallet_ref:h(4),network:'base',profile:'shared-custody-wallet-v1',withdrawal_threshold:2,recovery_scope:'account-and-wallet',nonce:h(5),created_at:now,expires_at:now+60000};
let checks=0,reads=0,hooks=0;
const proxy=value=>new Proxy(value,{get(_target,key){if(key==='then')return undefined;reads++;throw Error('PROVIDER_FIELD_GET_MUST_NOT_RUN');}});
for(const [base,snapshot,draw] of [[challenge,snapshotChallenge,drawChallenge],[host,snapshotHostPairingRequest,drawHostPairingRequest],[shared,snapshotSharedCustodyRequest,drawSharedCustodyRequest]]){
 assert.deepEqual(snapshot(proxy(base),now),base);checks++;
 assert(Object.isFrozen(snapshot(base,now)));checks++;
 const first=Object.keys(base)[0],getter={...base};Object.defineProperty(getter,first,{get(){reads++;throw Error('GETTER_MUST_NOT_RUN');}});
 for(const bad of [getter,Object.defineProperty({...base},'toJSON',{value(){hooks++;return base;}}),{...base,[Symbol('extra')]:true},{...base,[first]:'x'.repeat(2049)},{...base,[first]:Infinity}]){
  assert.throws(()=>snapshot(bad,now));checks++;
 }
 assert.throws(()=>snapshot(new Proxy(base,{ownKeys(){throw Error('SENSITIVE_TEST_CANARY');}}),now),error=>error.message==='PUBLIC_JSON_VALUE_REQUIRED');checks++;
 let wire,encoders=0;
 const encoder=()=>{encoders++;return{addData(text){wire=text;},make(){},getModuleCount(){return 1;},isDark(){return false;}};};
 const canvas={getContext(){return{fillRect(){}};}};
 draw(canvas,proxy(base),encoder);assert.deepEqual(JSON.parse(wire),base);checks++;
 assert.throws(()=>draw(canvas,getter,encoder));assert.equal(encoders,1);checks++;
 // The serializer's own null-prototype projection bypasses inherited hooks.
 const original=Object.getOwnPropertyDescriptor(Object.prototype,'toJSON');let inherited;
 try{Object.defineProperty(Object.prototype,'toJSON',{configurable:true,value(){hooks++;throw Error('INHERITED_HOOK_MUST_NOT_RUN');}});inherited=snapshot(base,now);}
 finally{if(original)Object.defineProperty(Object.prototype,'toJSON',original);else delete Object.prototype.toJSON;}
 assert.deepEqual(inherited,base);checks++;
}
for(const [value,names]of [[{a:'x'.repeat(1500),b:'y'.repeat(1500)},['a','b']],[{a:'\n'.repeat(1500)},['a']],[{a:NaN},['a']]]){
 assert.throws(()=>publicDataJson(value,names));checks++;
}
let calls=0;const deny=async()=>{calls++;throw Error('NO_PROVIDER_CALL_EXPECTED');};
const native={approve:deny,prepareDeviceRequest:deny};
const authority={authenticate:deny,listDevices:deny,verifyDeviceRequest:deny,linkDevice:deny,revokeDevice:deny,verifyHostPairingRequest:deny,approveHostPairing:deny,waitHostPairingCompletion:deny,verifySharedCustodyProposal:deny,joinSharedCustodyProposal:deny};
const wallets={enrollRecoveryDevice:deny,revokeDeviceAuthority:deny};
const withHook=base=>Object.defineProperty({...base},'toJSON',{value(){hooks++;return base;}});
await assert.rejects(createProtectedDeviceLinking({native,authority,wallets,clock:()=>now}).enrollDevice(withHook(challenge)));checks++;
await assert.rejects(createHostDevicePairing({native,authority,wallets,clock:()=>now}).approveHostPairingRequest(withHook(host)));checks++;
await assert.rejects(createSharedCustodyLinking({native,authority,wallets,clock:()=>now}).joinSharedCustodyRequest(withHook(shared)));checks++;
assert.equal(calls,0);checks++;
assert.deepEqual(await createProtectedDeviceLinking({native:{...native,async prepareDeviceRequest(){return proxy(challenge);}},authority,wallets,clock:()=>now}).createDeviceRequest(),challenge);checks++;
assert.deepEqual(await createHostDevicePairing({native:{async prepareHostPairing(){return proxy(host);}},authority,wallets,clock:()=>now}).createHostPairingRequest(),host);checks++;
const proposalAuthority={...authority,async authenticate(){return{account_ref:h(2),device_ref:h(3),key_fingerprint:h(6),authorization_epoch:1};},async createSharedCustodyProposal(){return proxy(shared);}};
assert.deepEqual(await createSharedCustodyLinking({native,authority:proposalAuthority,wallets,clock:()=>now}).createSharedCustodyRequest(),shared);checks++;
let inspections=0;
const automatic=automaticQrVerification({inspect:async()=>{inspections++;},isActive:()=>true,onState(){}});
try{await automatic.verify(withHook(challenge));assert.equal(inspections,0);checks++;await automatic.verify(proxy(challenge));assert.equal(inspections,1);checks++;}
finally{automatic.reset();}
assert.equal(reads,0);checks++;assert.equal(hooks,0);checks++;
console.log(`Passed ${checks} bounded QR/proposal object, getter/toJSON isolation and no-provider-dispatch checks. Synthetic inputs only.`);
