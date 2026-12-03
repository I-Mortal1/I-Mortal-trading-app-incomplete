import test from 'node:test';
import assert from 'node:assert/strict';
import {loadNativeRuntime} from '../src/native-worker.mjs';
import {SignedRuntimeReleaseVerifier} from '../src/signed-runtime-release.mjs';
import {createPublicKey} from 'node:crypto';
const inactiveImport={execution:{enabled:true,ownerKeyPolicy:'isolated'}};

test('unknown capability aliases are rejected before activation or import',async()=>{
 for(const key of ['shell','bash','exec','readFile','writeFile','env','resolveCredential','apiKey','privateKey','signTransaction','context','unreviewedCallback']){
  await assert.rejects(loadNativeRuntime(inactiveImport,{[key]:async()=>null}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
 }
});
test('nested capability containers cannot smuggle authority',async()=>{
 await assert.rejects(loadNativeRuntime(inactiveImport,{context:{readFile:async()=>null}}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('device proof capability must be a direct function reference',async()=>{
 for(const value of [null,{},'opaque-looking-text',1,true,undefined])await assert.rejects(loadNativeRuntime(inactiveImport,{proveTradingDevicePossession:value}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('release verifier cannot be a caller-forged object or callback',async()=>{
 for(const value of [{verify:async()=>true},async()=>true,null,'public-reference',undefined])await assert.rejects(loadNativeRuntime(inactiveImport,{runtimeReleaseVerifier:value}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('reviewed proof callback is not invoked by configuration validation',async()=>{
 let calls=0;
 await assert.rejects(loadNativeRuntime(inactiveImport,{proveTradingDevicePossession:async()=>{calls++;}}),/TEE_PRODUCTION_ACTIVATION_REQUIRED/);
 assert.equal(calls,0);
});
test('even an undefined unknown field is rejected',async()=>{
 await assert.rejects(loadNativeRuntime(inactiveImport,{shell:undefined}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('copying the verifier prototype does not create authority',async()=>{
 const forged=Object.create(SignedRuntimeReleaseVerifier.prototype);
 assert.equal(SignedRuntimeReleaseVerifier.isVerifier(forged),false);
 await assert.rejects(loadNativeRuntime(inactiveImport,{runtimeReleaseVerifier:forged}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('constructed public-only verifier passes type checks but cannot activate',async()=>{
 // RFC 8032 public verification key only. No private key or new signature.
 const publicKey=createPublicKey({key:Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','hex'),format:'der',type:'spki'});
 let calls=0;const callback=()=>{calls++;throw Error('must not invoke');};
 const runtimeReleaseVerifier=new SignedRuntimeReleaseVerifier({publicKey,currentRelease:callback,immutableInstallation:callback,clock:callback});
 assert.equal(SignedRuntimeReleaseVerifier.isVerifier(runtimeReleaseVerifier),true);
 await assert.rejects(loadNativeRuntime(inactiveImport,{runtimeReleaseVerifier}),/TEE_PRODUCTION_ACTIVATION_REQUIRED/);
 assert.equal(calls,0);
});
