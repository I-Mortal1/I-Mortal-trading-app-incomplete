import test from 'node:test';
import assert from 'node:assert/strict';
import {publicToolData,validateModelCalls} from '../src/llm-auth-boundary.mjs';

test('provider-prefixed credential fields and environment containers never reach model data',()=>{
 const input={balance:'12',network:'ethereum',publicKey:'public',credentialRef:'opaque',apiKeyFingerprint:'public-digest'};
 for(const key of ['UNISWAP_API_KEY','jupiterApiKey','theGraphAccessToken','bankr_api_secret',
  'AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','providerClientSecret','walletPrivateKeyPem',
  'GOOGLE_APPLICATION_CREDENTIALS','env','process.env','environment','environment_variables','dotenv']){
  input[key]={value:'SYNTHETIC_BOUNDARY_CANARY'};
 }
 const output=JSON.parse(JSON.stringify(publicToolData({nested:input})));
 assert.deepEqual(output,{nested:{balance:'12',network:'ethereum',publicKey:'public',credentialRef:'opaque',apiKeyFingerprint:'public-digest'}});
});

test('redacted credential fields do not invoke getters',()=>{
 let reads=0;const input={balance:1};
 for(const key of ['providerApiKey','environment','GOOGLE_APPLICATION_CREDENTIALS']){
  Object.defineProperty(input,key,{enumerable:true,get(){reads++;throw Error('SYNTHETIC_BOUNDARY_CANARY');}});
 }
 assert.equal(publicToolData(input).balance,1);assert.equal(reads,0);
});

test('model tool allowlist denies shell file environment identity and signing capabilities',()=>{
 for(const name of ['bash','shell','exec','spawn','read_file','write_file','read_env','set_env',
  'get_api_key','cloud_admin','login','register','link_account','sign_transaction','broadcast_transaction']){
  assert.throws(()=>validateModelCalls([{type:'function',id:'test',function:{name,arguments:'{}'}}]),/CHAT_PLAN_INVALID/);
 }
});

test('API-token aliases, generic secrets and protected capability fields are never model data',()=>{
 const value={symbol:'ETH',token:{symbol:'USDC'},publicKey:'public',apiKeyFingerprint:'public-digest'};
 for(const key of ['secret','apiToken','authToken','bearerToken','idToken','providerSecret',
  'providerApiToken','providerAuthToken','providerBearerToken','providerIdToken',
  'providerPasscode','providerOtp','providerTotp','providerVerificationCode','providerRecoveryCode',
  'providerSigningKey','oneclawSignerHandle','providerDeviceProof','providerAttestationProof',
  'providerSessionProof','databaseUrl','databaseConnectionString','applicationCredentials'])value[key]='SYNTHETIC_ALIAS_BOUNDARY_CANARY';
 assert.deepEqual(JSON.parse(JSON.stringify(publicToolData({nested:value}))),{nested:{symbol:'ETH',token:{symbol:'USDC'},publicKey:'public',apiKeyFingerprint:'public-digest'}});
});

test('protected alias getters are removed without being invoked',()=>{
 let reads=0;const input={available:true};
 for(const key of ['providerSecret','providerApiToken','oneclawSignerHandle','providerAttestationProof'])Object.defineProperty(input,key,{enumerable:true,get(){reads++;throw Error('SYNTHETIC_ALIAS_BOUNDARY_CANARY');}});
 assert.equal(publicToolData(input).available,true);assert.equal(reads,0);
});
