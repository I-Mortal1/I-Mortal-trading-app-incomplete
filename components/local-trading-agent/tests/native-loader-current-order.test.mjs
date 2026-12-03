// I_Mortal SOFTWARE ordering tests. Fake verifier is never production evidence.
import test,{mock} from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
const events=[];
let failAt=0,checks=0,factories=0;
const sha='a'.repeat(64);
class PublicOrderingFake {
 static isVerifier(value){return value instanceof PublicOrderingFake;}
 async verify(){events.push('verify');return Object.freeze({entrySha256:sha,manifestDigest:'b'.repeat(64)});}
 async assertCurrent(){events.push('current');if(++checks===failAt)throw Error('SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED');return true;}
}
mock.module('../src/signed-runtime-release.mjs',{namedExports:{SignedRuntimeReleaseVerifier:PublicOrderingFake}});
mock.module('./loader-lifecycle-public-runtime.mjs',{namedExports:{createNativeTradingRuntime:()=>{events.push('factory');factories++;return {nativeHost:{}};}}});
const {loadNativeRuntime}=await import('../src/native-worker.mjs');
const config={runtimeModule:fileURLToPath(new URL('./loader-lifecycle-public-runtime.mjs',import.meta.url)),runtimeSha256:sha,runtimeReleaseRoot:fileURLToPath(new URL('.',import.meta.url))};
function reset(at){events.length=0;failAt=at;checks=0;factories=0;}
test('authorization loss at the pre-import check prevents factory execution',async()=>{
 reset(1);await assert.rejects(loadNativeRuntime(config,{runtimeReleaseVerifier:new PublicOrderingFake()}),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
 assert.equal(factories,0);
});
test('authorization loss after import prevents factory execution',async()=>{
 reset(2);await assert.rejects(loadNativeRuntime(config,{runtimeReleaseVerifier:new PublicOrderingFake()}),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
 assert.equal(factories,0);
});
test('authorization loss after factory withholds the runtime',async()=>{
 reset(3);await assert.rejects(loadNativeRuntime(config,{runtimeReleaseVerifier:new PublicOrderingFake()}),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
 assert.equal(factories,1);
});
test('software ordering requires both checks before factory and another afterward',async()=>{
 reset(0);const runtime=await loadNativeRuntime(config,{runtimeReleaseVerifier:new PublicOrderingFake()});
 assert.deepEqual(events,['verify','current','current','factory','current']);
 assert.equal(runtime.nativeHost.liveExecutionEnabled,false);
});
