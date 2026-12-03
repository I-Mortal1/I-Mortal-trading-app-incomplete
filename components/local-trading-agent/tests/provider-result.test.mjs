// I_Mortal public synthetic results only; syntax is not transaction verification.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {I_MortalOrderResult,I_MortalSwapResult,I_MortalOrderObservation,I_MortalCancelResult,I_MortalGasSubmission,I_MortalJournalRows,I_MortalOrderIdentity,I_MortalJournalPage} from '../src/provider-result.mjs';
test('order projection keeps only frozen identity and never reads unrelated diagnostics',()=>{
 let reads=0;const source={id:'public-order'};Object.defineProperty(source,'unrelated',{get(){reads++;throw Error('active');}});
 const copy=I_MortalOrderResult(source);source.id='changed';assert.deepEqual(copy,{id:'public-order'});assert(Object.isFrozen(copy));assert.equal(reads,0);
});
test('known-field getters and proxies are denied without executing hooks',()=>{
 let reads=0;const source={};Object.defineProperty(source,'id',{enumerable:true,get(){reads++;return 'public-order';}});
 for(const value of [source,new Proxy({id:'public-order'},{get(){reads++;throw Error('active');}})])assert.throws(()=>I_MortalOrderResult(value),/ORDER_RECONCILIATION_MISMATCH/);assert.equal(reads,0);
});
test('swap requires one unambiguous immutable public identity',()=>{
 const source={hash:'public-hash'},copy=I_MortalSwapResult(source);source.hash='changed';assert.deepEqual(copy,{hash:'public-hash'});assert(Object.isFrozen(copy));
 assert.deepEqual(I_MortalSwapResult({hash:null,signature:'public-signature'}),{signature:'public-signature'});
 for(const value of [{},{hash:'a',signature:'b'},{hash:{}},{signature:1}])assert.throws(()=>I_MortalSwapResult(value),/INVALID_SWAP_TRANSACTION/);
});
test('public references are bounded strings without whitespace or coercion',()=>{
 for(const id of ['',1,'with space','public\n','x'.repeat(161),{toString(){throw Error('must not run');}}])assert.throws(()=>I_MortalOrderResult({id}),/ORDER_RECONCILIATION_MISMATCH/);
});
test('observation snapshot retains only explicit status and numeric observations',()=>{
 const source={id:'public-order',symbol:'A/B',status:'open',filled:0,remaining:1,extra:'discarded'},copy=I_MortalOrderObservation(source);source.status='closed';source.filled=99;
 assert.deepEqual(copy,{id:'public-order',symbol:'A/B',status:'open',filled:0,remaining:1});assert(Object.isFrozen(copy));
 assert.deepEqual(I_MortalOrderObservation({id:'public-order',symbol:'A/B',status:'open',filled:null}),{id:'public-order',symbol:'A/B',status:'open',filled:null});
});
test('invalid status or numeric observations cannot reach reconciliation',()=>{
 for(const patch of [{status:'other'},{filled:-1},{filled:Infinity},{remaining:'1'}])assert.throws(()=>I_MortalOrderObservation({id:'public-order',symbol:'A/B',status:'open',...patch}),/ORDER_RECONCILIATION_MISMATCH/);
});
test('cancellation projection binds the exact requested order without provider metadata',()=>{
 const source={id:'public-order',extra:'discarded'},copy=I_MortalCancelResult(source,'public-order');source.id='changed';assert.deepEqual(copy,{id:'public-order'});assert(Object.isFrozen(copy));
 for(const value of [{},{id:'other-order'},{canceled:true}])assert.throws(()=>I_MortalCancelResult(value,'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
});
test('cancellation getter is denied without invoking it',()=>{
 let reads=0;const source={};Object.defineProperty(source,'id',{enumerable:true,get(){reads++;return 'public-order';}});
 assert.throws(()=>I_MortalCancelResult(source,'public-order'),/CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);assert.equal(reads,0);
});
test('gas submission projects one immutable reference or a primitive reference string',()=>{
 const value={reference:'public-ref',extra:'discarded'},copy=I_MortalGasSubmission(value);value.reference='changed';assert.equal(copy.reference,'public-ref');assert.deepEqual(copy.result,{reference:'public-ref'});assert(Object.isFrozen(copy.result));
 assert.deepEqual(I_MortalGasSubmission('public-ref'),{reference:'public-ref',result:'public-ref'});
 for(const value of [{hash:'one',signature:'two'},{},42])assert.throws(()=>I_MortalGasSubmission(value),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);
});
test('gas submission reference getter cannot execute',()=>{
 let reads=0;const value={};Object.defineProperty(value,'reference',{enumerable:true,get(){reads++;return 'public-ref';}});
 assert.throws(()=>I_MortalGasSubmission(value),/WALLET_NETWORK_FEE_DENIED_OR_UNCERTAIN/);assert.equal(reads,0);
});

test('journal rows detach and freeze only reconciliation metadata',()=>{
 const row={providerId:'public-order',status:'submitted',amount:'1'},rows=[row],copy=I_MortalJournalRows(rows);row.providerId='changed';row.status='uncertain';rows.length=0;
 assert.deepEqual(copy,[{providerId:'public-order',status:'submitted'}]);assert(Object.isFrozen(copy)&&Object.isFrozen(copy[0]));
});
test('journal projection ignores unrelated diagnostics and overridden array methods',()=>{
 let reads=0;const row={providerId:'public-order',status:'submitted'},rows=[row];Object.defineProperty(row,'diagnostic',{get(){reads++;throw Error('unread');}});Object.defineProperty(rows,'filter',{get(){reads++;throw Error('unread');}});
 assert.equal(I_MortalJournalRows(rows)[0].providerId,'public-order');assert.equal(reads,0);
});
test('journal array and row getters are denied without execution',()=>{
 let reads=0;const row={status:'submitted'};Object.defineProperty(row,'providerId',{enumerable:true,get(){reads++;return 'public-order';}});
 const rows=[];Object.defineProperty(rows,'0',{enumerable:true,get(){reads++;return row;}});
 for(const value of [[row],rows])assert.throws(()=>I_MortalJournalRows(value),/ORDER_RECONCILIATION_MISMATCH/);assert.equal(reads,0);
});
test('journal proxies and sparse or oversized arrays fail closed',()=>{
 let reads=0;for(const value of [new Proxy([],{get(){reads++;throw Error('unread');}}),[new Proxy({},{get(){reads++;throw Error('unread');}})],new Array(2),new Array(100001),{}])assert.throws(()=>I_MortalJournalRows(value),/ORDER_RECONCILIATION_MISMATCH/);assert.equal(reads,0);
});
test('journal status and provider identities use explicit primitive contracts',()=>{
 for(const row of [{status:'other',providerId:'public-order'},{status:'submitted',providerId:undefined},{status:'submitted',providerId:'with space'},{status:'submitted',providerId:{toString(){throw Error('unread');}}}])assert.throws(()=>I_MortalJournalRows([row]),/ORDER_RECONCILIATION_MISMATCH/);
 assert.deepEqual(I_MortalJournalRows([{status:'reserved',providerId:null},{status:'uncertain',providerId:null}]),[{status:'reserved',providerId:null},{status:'uncertain',providerId:null}]);
});
test('journal null-prototype SQL-style rows are supported',()=>{
 const row=Object.assign(Object.create(null),{status:'submitted',providerId:'public-order'});assert.deepEqual(I_MortalJournalRows([row]),[{status:'submitted',providerId:'public-order'}]);
});

test('order input identity rejects nonprimitive and malformed values without coercion',()=>{
 let reads=0;const active={toString(){reads++;throw Error('unread');},get valueOf(){reads++;throw Error('unread');}};
 for(const value of [active,new Proxy(active,{get(){reads++;throw Error('unread');}}),null,undefined,1,'','bad space','line\n','x'.repeat(161)])assert.throws(()=>I_MortalOrderIdentity(value),/UNKNOWN_ORDER/);
 assert.equal(reads,0);
});
test('order identity preserves exact public provider reference',()=>{
 for(const value of ['public-order','0xabc','venue:123.4_5','x'.repeat(160)])assert.equal(I_MortalOrderIdentity(value),value);
});

test('journal page snapshot detaches bounded monotonic rows',()=>{const source={rows:[{intentId:'i',providerId:'public-order',status:'submitted'}],nextCursor:''},copy=I_MortalJournalPage(source,'');source.rows[0].providerId='changed';assert.equal(copy.rows[0].providerId,'public-order');assert(Object.isFrozen(copy.rows));});
test('journal page rejects oversized sparse regressing or mismatched cursors',()=>{for(const page of [{rows:new Array(6),nextCursor:''},{rows:new Array(1),nextCursor:''},{rows:[{intentId:'a',providerId:'p',status:'submitted'}],nextCursor:''},{rows:[],nextCursor:'x'}])assert.throws(()=>I_MortalJournalPage(page,'b'),/ORDER_RECONCILIATION_MISMATCH/);});
test('journal page getters never execute',()=>{let reads=0;const source={nextCursor:''};Object.defineProperty(source,'rows',{enumerable:true,get(){reads++;return [];}});assert.throws(()=>I_MortalJournalPage(source,''),/ORDER_RECONCILIATION_MISMATCH/);assert.equal(reads,0);});
