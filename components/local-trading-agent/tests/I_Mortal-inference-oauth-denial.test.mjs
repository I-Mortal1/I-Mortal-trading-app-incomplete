import test from 'node:test';
import assert from 'node:assert/strict';
import {NosanaAccountOAuth} from '../src/nosana-account-oauth.mjs';
test('I_Mortal inference OAuth availability does not inspect host flags',()=>{
 let reads=0;const host=new Proxy({}, {get(){reads++;throw Error('PUBLIC_HOST_TRAP');}});
 const flow=new NosanaAccountOAuth({nativeHost:host});assert.equal(flow.available,false);assert.equal(reads,0);
});
test('I_Mortal inference OAuth denies before caller input inspection',async()=>{
 let reads=0;const options=new Proxy({}, {get(){reads++;throw Error('PUBLIC_INPUT_TRAP');}});
 const flow=new NosanaAccountOAuth({nativeHost:{}});await assert.rejects(flow.connect(options),/TEE_PROTECTED_EXECUTION_REQUIRED/);assert.equal(reads,0);
});
test('I_Mortal inference OAuth cannot reach token, authorization or storage callbacks',async()=>{
 let calls=0;const trap=()=>{calls++;throw Error('UNEXPECTED_PORT');};
 const flow=new NosanaAccountOAuth({nativeHost:{inferenceAccountEnrollmentEnabled:true,approvedInferenceOAuthConfiguration:trap,openInferenceAuthorizationSession:trap},fetchImpl:trap,clock:trap});
 await assert.rejects(flow.connect({caller:{},authenticate:trap,reserve:trap,save:trap,uncertain:trap}),/TEE_PROTECTED_EXECUTION_REQUIRED/);assert.equal(calls,0);
});
