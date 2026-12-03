import assert from 'node:assert/strict';import{pathToFileURL}from'node:url';import{resolve}from'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {createHostDevicePairing}=await import(new URL('host-device-pairing.mjs',root));
const {createSharedCustodyLinking}=await import(new URL('shared-custody-linking.mjs',root));
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),d='d'.repeat(64),now=Date.now();
const host={protocol:'imortal-host-device-pairing-v1',request_ref:a,host_ref:d,host_channel_fingerprint:c,nonce:b,created_at:now,expires_at:now+60000};
const shared={protocol:'imortal-shared-custody-proposal-v1',request_ref:a,proposer_account_ref:d,proposer_device_ref:d,wallet_ref:b,network:'base',profile:'shared-custody-wallet-v1',withdrawal_threshold:2,recovery_scope:'account-and-wallet',nonce:c,created_at:now,expires_at:now+60000};
for(const kind of ['host-approval','shared-join']){
 const controller=new AbortController();let authentications=0,commits=0;
 const authority={async authenticate(){if(++authentications===2)queueMicrotask(()=>queueMicrotask(()=>controller.abort()));return {account_ref:a,device_ref:b,key_fingerprint:c,authorization_epoch:1};},async verifyHostPairingRequest(){return{...host,pending_host_verified:true,attested_channel_verified:true};},async approveHostPairing(){commits++;throw Error('commit should not be dispatched');},async waitHostPairingCompletion(){throw Error();},async verifySharedCustodyProposal(){return{current_proposer_verified:true,request_ref:a};},async joinSharedCustodyProposal(){commits++;throw Error('commit should not be dispatched');}};
 const ports={native:{async approve(){return {opaque:'synthetic-proof'};}},authority,wallets:{},clock:()=>now};
 const api=kind==='host-approval'?createHostDevicePairing(ports):createSharedCustodyLinking(ports);
 await assert.rejects(kind==='host-approval'?api.approveHostPairingRequest(host,{signal:controller.signal}):api.joinSharedCustodyRequest(shared,{signal:controller.signal}));
 assert.equal(controller.signal.aborted,true);assert.equal(commits,0,kind+' must not commit after abort between verifier and caller continuation');
}
console.log('Passed host-approval and shared-join helper-continuation abort races. Synthetic providers only.');
