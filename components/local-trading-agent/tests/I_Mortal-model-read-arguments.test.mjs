// I_Mortal public fixtures only; no credentials, filesystem broker or signer.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createBankrConversation,validateReadTool} from '../src/bankr-conversation.mjs';
import {softwareInspection} from './inspection-fixture.mjs';
const denied=/^Error: CHAT_PLAN_INVALID$/;
test('I_Mortal every read tool retains its closed public argument shape',()=>{
 const rows=[['agent_status',{}],['account_data',{section:'balances'}],['trade_status',{connectionId:'11111111-1111-1111-1111-111111111111',orderId:'public-order'}],['market_search',{query:'ETH',network:'ethereum'}],['market_history',{key:'a'.repeat(64),range:'1d'}]];
 for(const [name,args] of rows){const result=validateReadTool(name,args);assert.equal(Object.getPrototypeOf(result),null);assert.equal(Object.isFrozen(result),true);assert.deepEqual({...result},args);}
});
test('I_Mortal read argument getters are never invoked',()=>{
 let calls=0;assert.throws(()=>validateReadTool('account_data',{get section(){calls++;return 'balances';}}),denied);assert.equal(calls,0);
});
test('I_Mortal read argument proxy traps are never invoked',()=>{
 let calls=0;const args=new Proxy({section:'balances'},{ownKeys(){calls++;return [];},getPrototypeOf(){calls++;return Object.prototype;},get(){calls++;return 'balances';}});
 assert.throws(()=>validateReadTool('account_data',args),denied);assert.equal(calls,0);
});
test('I_Mortal hidden symbol and inherited argument fields are rejected',()=>{
 const hidden=Object.defineProperty({section:'balances'},'extra',{value:'public'});
 for(const args of [hidden,{section:'balances',[Symbol('extra')]:'public'},Object.create({section:'balances'}),[]])assert.throws(()=>validateReadTool('account_data',args),denied);
});
test('I_Mortal read argument snapshot survives later input mutation',()=>{
 const args={section:'balances'},result=validateReadTool('account_data',args);args.section='transactions';assert.equal(result.section,'balances');assert.throws(()=>{result.section='pnl';},TypeError);
});
test('I_Mortal unlisted capabilities and invalid public values cannot dispatch',()=>{
 for(const name of ['shell','read_file','write_file','credentials','sign','prepare_transaction'])assert.throws(()=>validateReadTool(name,{}),denied);
 for(const args of [{},{section:'other'},{section:()=> 'balances'},{section:'balances',path:'.env'}])assert.throws(()=>validateReadTool('account_data',args),denied);
 assert.throws(()=>validateReadTool('market_search',{query:'x'.repeat(201)}),denied);
 assert.throws(()=>validateReadTool('market_history',{key:'not-a-public-key',range:'1d'}),denied);
});
const tool=(name,args,id='public-call')=>({type:'function',id,function:{name,arguments:JSON.stringify(args)}});
function chat(calls){let rounds=0;return createBankrConversation({model:'public-fixture',inspectConnection:softwareInspection,
 completeModel:async()=>({choices:[{message:rounds++===0?{role:'assistant',content:null,tool_calls:calls}:{role:'assistant',content:'Public answer'}}]})});}
test('I_Mortal actual conversation dispatch receives the frozen validated snapshot',async()=>{
 const conversation=chat([tool('account_data',{section:'balances'})]);let reads=0;
 const result=await conversation.respond({accountId:'public-account',sessionId:'public-session'},'Show my balances',{read:async(name,args)=>{
  reads++;assert.equal(name,'account_data');assert.equal(Object.isFrozen(args),true);assert.equal(Object.getPrototypeOf(args),null);assert.throws(()=>{args.section='transactions';},TypeError);return {section:'balances',assets:[]};
 }});
 assert.equal(reads,1);assert.equal(result.hasExecutionAuthority,false);assert.equal(result.evidence[0].data.section,'balances');
});
test('I_Mortal later invalid tool prevents all earlier reads in its batch',async()=>{
 const conversation=chat([tool('account_data',{section:'balances'},'one'),tool('market_search',{query:'ETH',shell:'not-allowed'},'two')]);let reads=0;
 await assert.rejects(conversation.respond({accountId:'public-account',sessionId:'public-session'},'Show my balances',{read:async()=>{reads++;return {};}}),denied);assert.equal(reads,0);
});
