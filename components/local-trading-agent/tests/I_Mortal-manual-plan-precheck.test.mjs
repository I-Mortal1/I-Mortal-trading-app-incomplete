import test from 'node:test';
import assert from 'node:assert/strict';
import {snapshotManualPlanData} from '../src/manual-plan-snapshot.mjs';
const denied=/CHAT_TRANSACTION_NOT_CONFIGURED/;
test('I_Mortal oversized manual fields and names reject',()=>{
 for(const data of [{value:'x'.repeat(262145)},{value:'\u20ac'.repeat(90000)},{['X'.repeat(262145)]:true}])assert.throws(()=>snapshotManualPlanData(data),denied);
});
test('I_Mortal excessive manual property counts reject without getter invocation',()=>{
 let calls=0;const data=Object.fromEntries(Array.from({length:4097},(_,i)=>['field'+i,undefined]));
 Object.defineProperty(data,'getter',{enumerable:true,get(){calls++;throw Error();}});
 assert.throws(()=>snapshotManualPlanData(data),denied);assert.equal(calls,0);
});
test('I_Mortal maximum supported public EVM calldata remains intact',()=>{
 const data='0x'+'00'.repeat(65536),result=snapshotManualPlanData({payload:{transaction:{data}}});
 assert.equal(result.payload.transaction.data,data);assert(Object.isFrozen(result.payload.transaction));
});
test('I_Mortal forbidden material field names remain denied',()=>{
 for(const key of ['privateKey','deviceEncryptedKey','ownerWrappedKey','registrationKeyBackup','apiSecret','environment'])assert.throws(()=>snapshotManualPlanData({[key]:'PUBLIC_DENIED_FIXTURE'}),denied);
 for(const key of ['ｐｒｉｖａｔｅ＿ｋｅｙ','ａｐｉ－ｋｅｙ','ｏｗｎｅｒ＿ｅｎｃｒｙｐｔｅｄ＿ｋｅｙ','ｋｅｙ＿ｂｌｏｂ']){
  assert.throws(()=>snapshotManualPlanData({nested:{[key]:'PUBLIC_DENIED_FIXTURE'}}),denied);
 }
 for(const key of ['policy','policyDecisionTrace','ｐｏｌｉｃｙ','ｐｏｌｉｃｙ＿ｂｏｄｙ']){
  assert.throws(()=>snapshotManualPlanData({nested:{[key]:'PUBLIC_DENIED_FIXTURE'}}),denied);
 }
 const field='ｐｏｌｉｃｙ＿ｈａｓｈ';
 assert.equal(snapshotManualPlanData({[field]:'public-fixture'})[field],'public-fixture');
});
