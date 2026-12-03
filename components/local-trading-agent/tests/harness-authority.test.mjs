import test from 'node:test';
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {createBankrConversation} from './model-broker-fixture.mjs';
import {validateModelCalls} from '../src/llm-auth-boundary.mjs';
import {OfficialCliMarketData, requireOfficialCliSessionIdentity} from '../src/official-cli-market.mjs';
import {KrakenCliPaperConnector, requirePaperCliSessionIdentity} from '../src/kraken-cli-paper.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
const call=(name,args='{}',id='one')=>({type:'function',id,function:{name,arguments:args}});
test('invalid later arguments cannot trigger an earlier account read',async()=>{
 for(const later of [call('account_data','{"section":"env"}','two'),call('agent_status','{"path":".env"}','two'),call('market_search','not-json','two'),call('prepare_agent','{}','two')]){
  let reads=0;
  const conversation=createBankrConversation({inspectConnection:softwareInspection,resolveCredential:async()=>'bk_synthetic_fixture_only',model:'fixture',fetchImpl:async()=>new Response(JSON.stringify({choices:[{message:{role:'assistant',tool_calls:[call('agent_status'),later]}}]}))});
  await assert.rejects(conversation.respond({accountId:'a',sessionId:'s'},'status',{read(){reads++;return {};}}));
  assert.equal(reads,0);
 }
});
test('tool call accessors are rejected without executing them',()=>{
 let invoked=0;
 for(const field of ['type','id','function']){
  const value=call('agent_status');Object.defineProperty(value,field,{get(){invoked++;throw Error('active');},enumerable:true});
  assert.throws(()=>validateModelCalls([value]),/CHAT_PLAN_INVALID/);
 }
 const fn=call('agent_status');Object.defineProperty(fn.function,'name',{get(){invoked++;return 'agent_status';},enumerable:true});
 assert.throws(()=>validateModelCalls([fn]),/CHAT_PLAN_INVALID/);assert.equal(invoked,0);
});
test('proxy and sparse call batches cannot execute traps or getters',()=>{
 let invoked=0;const handler={ownKeys(){invoked++;throw Error('trap');},get(){invoked++;throw Error('trap');},getPrototypeOf(){invoked++;throw Error('trap');}};
 for(const value of [new Proxy([call('agent_status')],handler),[new Proxy(call('agent_status'),handler)],[{...call('agent_status'),function:new Proxy(call('agent_status').function,handler)}]])assert.throws(()=>validateModelCalls(value),/CHAT_PLAN_INVALID/);
 const array=[call('agent_status')];Object.defineProperty(array,'0',{get(){invoked++;return call('agent_status');}});
 assert.throws(()=>validateModelCalls(array),/CHAT_PLAN_INVALID/);assert.throws(()=>validateModelCalls(new Array(1)),/CHAT_PLAN_INVALID/);assert.equal(invoked,0);
});
test('validated calls are detached and immutable',()=>{
 const original=call('agent_status'),validated=validateModelCalls([original]);original.function.name='shell';original.id='changed';
 assert.equal(validated[0].function.name,'agent_status');assert.equal(validated[0].id,'one');assert.throws(()=>{validated[0].function.name='read_file';},TypeError);
});
test('capability aliases never enter model tool dispatch',()=>{
 for(const name of ['bash','sh','powershell','cmd','exec','spawn','terminal','read_file','write_file','edit_file','apply_patch','dotenv','getenv','read_env','get_api_key','export_key','decrypt_key','evaluate','run_code','http_request'])assert.throws(()=>validateModelCalls([call(name)]),/CHAT_PLAN_INVALID/);
});
test('official CLI denies market reads before session authorization when protected egress is unavailable',async()=>{
 const reader=new OfficialCliMarketData({toolsRoot:resolve('nonexistent-public-cli'),authorizeSession:async()=>assert.fail('session authorization called')});
 await assert.rejects(reader.ticker('s','okx','BTC/USDT'),/^Error: TEE_PROTECTED_EGRESS_REQUIRED$/);
});
test('paper CLI denies account reads before session authorization when protected egress is unavailable',async()=>{
 const reader=new KrakenCliPaperConnector({binaryPath:resolve('nonexistent-paper-cli'),binarySha256:'a'.repeat(64),stateRoot:resolve('nonexistent-paper-state'),verifyWindowsPrivateDirectory:()=>assert.fail('filesystem verification called'),authorizeSession:async()=>assert.fail('session authorization called')});
 await assert.rejects(reader.status('s'),/^Error: TEE_PROTECTED_EGRESS_REQUIRED$/);
});

test('official CLI detects session rotation and rejects revoked or malformed identities', () => {
 const caller = {accountId:'account', ownerDeviceId:'device', sessionId:'original', deviceAuthenticated:true};
 const identity = requireOfficialCliSessionIdentity(caller);
 caller.sessionId = 'rotated';
 assert.notEqual(requireOfficialCliSessionIdentity(caller), identity);
 for (const invalid of [null, {...caller, deviceAuthenticated:false},
  {...caller, sessionId:''}, {...caller, sessionId:42}, {...caller, sessionId:'s'.repeat(257)}]) {
  assert.throws(() => requireOfficialCliSessionIdentity(invalid), /^Error: VERIFIED_NATIVE_SESSION_REQUIRED$/);
 }
});

test('paper CLI captures the authenticated session and rejects malformed identities', () => {
 const caller = {accountId:'account', agentId:'agent', ownerDeviceId:'device',
  sessionId:'original', deviceAuthenticated:true};
 const identity = requirePaperCliSessionIdentity(caller);
 caller.sessionId = 'rotated';
 assert.deepEqual(identity, ['account', 'agent', 'device', 'original']);
 assert.notDeepEqual(requirePaperCliSessionIdentity(caller), identity);
 for (const invalid of [null, {...caller, deviceAuthenticated:false},
  {...caller, sessionId:''}, {...caller, sessionId:42}, {...caller, sessionId:'s'.repeat(257)}]) {
  assert.throws(() => requirePaperCliSessionIdentity(invalid), /^Error: VERIFIED_NATIVE_SESSION_REQUIRED$/);
 }
});
