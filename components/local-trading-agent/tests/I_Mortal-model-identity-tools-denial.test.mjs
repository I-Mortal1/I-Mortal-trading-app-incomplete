import test from 'node:test';import assert from 'node:assert/strict';
import {validateModelCalls} from '../src/llm-auth-boundary.mjs';
test('I_Mortal model tools cannot select metadata token exchange or impersonation capabilities',()=>{
 for(const name of ['metadata_request','fetch_metadata','sts_exchange','jwt_exchange','oidc_token',
  'oauth_exchange','mint_access_token','impersonate_service_account','get_identity_token','exchange_token']){
  assert.throws(()=>validateModelCalls([{type:'function',id:'public-fixture',function:{name,arguments:'{}'}}]),/^Error: CHAT_PLAN_INVALID$/);
 }
});
