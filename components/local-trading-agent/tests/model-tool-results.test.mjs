import test from 'node:test';
import assert from 'node:assert/strict';
import {projectModelToolResult as project} from '../src/model-tool-results.mjs';
import {createBankrConversation} from './model-broker-fixture.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
const plain=value=>JSON.parse(JSON.stringify(value));
test('each read result excludes unknown fields including unknown credential aliases',()=>{
 const cases=[['agent_status',{}, {liveExecutionEnabled:false,connections:[]}],['trade_status',{}, {id:'order',filled:'1',status:'closed'}],['account_data',{section:'pnl'},{total:'12',source:'ledger'}],['market_search',{}, {listings:[{symbol:'ETH',priceUsd:1}]}],['market_history',{}, {first:{at:1,price:2},observations:1}]];
 for(const [name,args,data] of cases)assert.deepEqual(plain(project(name,args,{...data,unexpected:'SYNTHETIC_UNRECOGNIZED_CREDENTIAL',raw:{any:'private'}})),data);
});
test('unknown getters and nested objects are never evaluated',()=>{
 let reads=0;const row={symbol:'ETH'},value={listings:[row]};
 for(const object of [row,value])Object.defineProperty(object,'unexpected',{enumerable:true,get(){reads++;throw Error('must not run');}});
 assert.deepEqual(plain(project('market_search',{},value)),{listings:[{symbol:'ETH'}]});assert.equal(reads,0);
});
test('known getters, proxies, wrong types and oversized arrays fail closed',()=>{
 let reads=0;const value={};Object.defineProperty(value,'total',{get(){reads++;return 'private';}});
 assert.throws(()=>project('account_data',{section:'pnl'},value));assert.equal(reads,0);
 for(const data of [new Proxy({},{}),{total:{}},{total:'x'.repeat(513)}])assert.throws(()=>project('account_data',{section:'pnl'},data));
 assert.throws(()=>project('market_search',{}, {listings:Array.from({length:13},()=>({symbol:'ETH'}))}));
 assert.throws(()=>project('market_history',{}, {first:{at:Infinity,price:1}}));
});
test('nested public source and history data keep only expected fields',()=>{
 assert.deepEqual(plain(project('market_history',{}, {first:{at:1,price:2,hidden:'private'},last:{at:3,price:4},notes:['Observed'],observations:2})),{first:{at:1,price:2},last:{at:3,price:4},notes:['Observed'],observations:2});
 assert.deepEqual(plain(project('market_search',{}, {sources:[{source:'provider',status:'available',count:1,hidden:'private'}]})),{sources:[{source:'provider',status:'available',count:1}]});
});
test('account sections cannot leak each others collections and secret text remains rejected',()=>{
 assert.deepEqual(plain(project('account_data',{section:'pnl'},{total:'1',assets:[{symbol:'ETH'}],transactions:[{amount:'9'}]})),{total:'1'});
 assert.throws(()=>project('account_data',{section:'unknown'},{}));assert.throws(()=>project('bash',{},{}));
 assert.throws(()=>project('market_search',{}, {listings:[{symbol:'bk_synthetic_secret_canary'}]}));
});
test('public balances, orders and connections retain useful numeric and nullable data',()=>{
 assert.deepEqual(plain(project('account_data',{section:'balances'},{available:true,totalValue:0,assets:[{symbol:'ETH',balance:'0',value:null}]})),{available:true,totalValue:0,assets:[{symbol:'ETH',balance:'0',value:null}]});
 assert.equal(project('trade_status',{}, {remaining:0,feeReconciliation:'deferred'}).remaining,0);
 assert.equal(project('agent_status',{}, {connections:[{connected:false,expiresAt:123}]}).connections[0].connected,false);
});
test('conversation sends projected results to inspector, model and evidence only',async()=>{
 let calls=0;const inspected=[];
 const chat=createBankrConversation({model:'fixture',resolveCredential:async()=> 'bk_fixture_not_real_secret',inspectConnection:async request=>{inspected.push(JSON.stringify(request));return softwareInspection(request);},fetchImpl:async(_url,options)=>{
  if(calls++===0)return new Response(JSON.stringify({choices:[{message:{role:'assistant',tool_calls:[{type:'function',id:'one',function:{name:'market_search',arguments:'{"query":"ETH"}'}}]}}]}));
  assert.ok(!options.body.includes('SYNTHETIC_UNRECOGNIZED_CREDENTIAL'));
  assert.equal(JSON.parse(JSON.parse(options.body).messages.at(-1).content).listings[0].symbol,'ETH');
  return new Response(JSON.stringify({choices:[{message:{role:'assistant',content:'Market data available.'}}]}));
 }});
 const result=await chat.respond({accountId:'a',sessionId:'s'},'Find ETH',{read:async()=>({listings:[{symbol:'ETH',unknown:'SYNTHETIC_UNRECOGNIZED_CREDENTIAL'}],unknown:'SYNTHETIC_UNRECOGNIZED_CREDENTIAL'})});
 assert.equal(result.hasExecutionAuthority,false);assert.ok(!JSON.stringify(result.evidence).includes('SYNTHETIC_UNRECOGNIZED_CREDENTIAL'));assert.ok(inspected.every(value=>!value.includes('SYNTHETIC_UNRECOGNIZED_CREDENTIAL')));
});
