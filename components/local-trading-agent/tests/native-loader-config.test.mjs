import test from 'node:test';
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {loadNativeRuntime} from '../src/native-worker.mjs';
const disabledImport={execution:{enabled:true,ownerKeyPolicy:'isolated'}};
test('unreviewed root fields are denied before activation',async()=>{
 for(const field of ['env','credentials','apiKey','password','privateKey','shell','loaderOptions','runtimeReleaseApproved','extra'])await assert.rejects(loadNativeRuntime({...disabledImport,[field]:'synthetic-only'}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('nested service configuration cannot carry extra authority',async()=>{
 for(const field of ['execution','inference','bankr'])await assert.rejects(loadNativeRuntime({...disabledImport,[field]:{enabled:true,ownerKeyPolicy:'isolated',credentials:'synthetic-only'}}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('service configuration containers must be plain records',async()=>{
 for(const value of [null,[],false,'disabled'])await assert.rejects(loadNativeRuntime({...disabledImport,bankr:value}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('an unsigned configuration cannot probe even a nonexistent runtime path',async()=>{
 await assert.rejects(loadNativeRuntime({runtimeModule:resolve('I_Mortal-public-nonexistent-probe.mjs'),runtimeSha256:'a'.repeat(64)}),/SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED/);
});
test('public origin and model settings have bounded reviewed types',async()=>{
 for(const config of [{allowedOrigin:'http://wallet.example'},{allowedOrigin:'https://wallet.example/path'},{bankr:{enabled:false,privacy:'public'}},{bankr:{enabled:false,model:{}}}])await assert.rejects(loadNativeRuntime({...disabledImport,...config}),/INVALID_NATIVE_WORKER_CONFIGURATION/);
});
test('public disabled service configuration preserves activation denial',async()=>{
 await assert.rejects(loadNativeRuntime({...disabledImport,bankr:{enabled:false,model:'review-model',privacy:'private'},inference:{enabled:false},allowedOrigin:'https://wallet.example'}),/TEE_PRODUCTION_ACTIVATION_REQUIRED/);
});
