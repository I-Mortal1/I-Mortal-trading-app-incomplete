// I_Mortal public facade fixtures only; no device keys or native signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import {guardDevicePorts,checkedDevicePort} from '../../account-authentication-host/wwwroot/device-operation-guard.mjs';
import {createProtectedDeviceLinking} from '../../account-authentication-host/wwwroot/protected-device-linking.mjs';
const denied=/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/;
const nativeNames=['approve','prepareDeviceRequest','prepareHostPairing','waitHostPairingApproval','createApprovedHostKey','completeSharedCustodyDevice'];
function fixture(){
 let nativeCalls=0;const never=async()=>{nativeCalls++;throw Error('UNEXPECTED_NATIVE_WORK');};
 const native=Object.fromEntries(nativeNames.map(name=>[name,never]));
 const authority={authenticate:async()=>({account_ref:'a'.repeat(64),device_ref:'b'.repeat(64),key_fingerprint:'c'.repeat(64),authorization_epoch:1}),listDevices:async()=>[],verifyDeviceRequest:never,linkDevice:never,revokeDevice:never};
 const wallets={enrollRecoveryDevice:never,revokeDeviceAuthority:never};
 return {native,authority,wallets,get calls(){return nativeCalls;}};
}
test('I_Mortal every guarded native device operation denies before provider work',async()=>{
 const f=fixture(),guard=guardDevicePorts(f);for(const name of nativeNames)await assert.rejects(guard.native[name]({accepted:true,handle:'public-fixture'}),denied);assert.equal(f.calls,0);
});
test('I_Mortal checked native device port retains JIT denial after continuity checks',async()=>{
 const f=fixture(),guard=guardDevicePorts(f);let checks=0;await assert.rejects(checkedDevicePort(guard.native,()=>{checks++;}).approve({accepted:true}),denied);assert.ok(checks>0);assert.equal(f.calls,0);
});
test('I_Mortal actual linking facade cannot create a key request through unaccepted JIT',async()=>{
 const f=fixture(),link=createProtectedDeviceLinking({...f,clock:()=>100000});await assert.rejects(link.createDeviceRequest(),denied);assert.equal(f.calls,0);
});
test('I_Mortal authenticated public device listing remains a read-only operation',async()=>{
 const f=fixture(),link=createProtectedDeviceLinking({...f,clock:()=>100000});assert.deepEqual(await link.listDevices(),[]);assert.equal(f.calls,0);
});
test('I_Mortal method replacement cannot bypass existing provider pin checks',async()=>{
 const f=fixture(),guard=guardDevicePorts(f);f.native.approve=async()=>{throw Error('UNEXPECTED_REPLACEMENT');};await assert.rejects(guard.native.approve({}),/^Error: DEVICE_PROVIDER_CHANGED_RECOMPOSITION_REQUIRED$/);assert.equal(f.calls,0);
});
test('I_Mortal authority and wallet mutations cannot bypass the native JIT block',async()=>{
 const f=fixture();for(const name of ['approveHostPairing','completeHostPairing','createSharedCustodyProposal','joinSharedCustodyProposal','revokeSharedDevice'])f.authority[name]=f.authority.linkDevice;
 const guard=guardDevicePorts(f);for(const name of ['linkDevice','revokeDevice','approveHostPairing','completeHostPairing','createSharedCustodyProposal','joinSharedCustodyProposal','revokeSharedDevice'])await assert.rejects(guard.authority[name]({accepted:true}),denied);
 for(const name of ['enrollRecoveryDevice','revokeDeviceAuthority'])await assert.rejects(guard.wallets[name]({accepted:true}),denied);assert.equal(f.calls,0);
});
