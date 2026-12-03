// I_Mortal synthetic public reservation input tests only.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {I_MortalJournalReservation,I_MortalJournalOutcome,I_MortalJournalReconciliation} from '../src/journal-reservation.mjs';
const request=()=>({accountId:'public-account',grantId:'public-grant',intentId:'public-intent',notional:'1',maximum:'2'});
test('reservation projects frozen primitive data',()=>{const source=request(),copy=I_MortalJournalReservation(source);source.notional='2';assert.equal(copy.notional,'1');assert(Object.isFrozen(copy));});
test('reservation getters and proxies never execute',()=>{let reads=0;const value=request();Object.defineProperty(value,'notional',{enumerable:true,get(){reads++;return '1';}});for(const item of [value,new Proxy(request(),{get(){reads++;throw Error('unread');}})])assert.throws(()=>I_MortalJournalReservation(item),/INVALID_BUDGET/);assert.equal(reads,0);});
test('reservation amounts never coerce active objects',()=>{let reads=0;for(const key of ['notional','maximum'])for(const value of [1,1n,null,undefined,{toString(){reads++;return '1';}}])assert.throws(()=>I_MortalJournalReservation({...request(),[key]:value}),/INVALID_BUDGET/);assert.equal(reads,0);});
test('reservation rejects unknown fields, missing fields and invalid decimal syntax',()=>{const missing=request();delete missing.intentId;for(const item of [missing,{...request(),extra:'discard'},...['0','01','-1','1.0','1\n','1e2','x'.repeat(102)].map(notional=>({...request(),notional}))])assert.throws(()=>I_MortalJournalReservation(item),/INVALID_BUDGET/);});
test('reservation IDs and large integers stay exact primitive values',()=>{for(const value of ['bad space','tail\n','', 'x'.repeat(161)])assert.throws(()=>I_MortalJournalReservation({...request(),grantId:value}),/INVALID_BUDGET/);const value='9'.repeat(101);assert.equal(I_MortalJournalReservation({...request(),maximum:value}).maximum,value);});

test('submitted outcome requires a bounded canonical provider identity',()=>{
 for(const reference of [null,undefined,'','bad space','trailing\n','x'.repeat(161),1,{}])assert.throws(()=>I_MortalJournalOutcome('g','i','submitted',reference),/INVALID_PROVIDER_REFERENCE/);
 assert.deepEqual(I_MortalJournalOutcome('g','i','submitted','public-order'),{grantId:'g',intentId:'i',status:'submitted',providerId:'public-order'});
});
test('uncertain outcome permits unknown identity without claiming submission',()=>{const value=I_MortalJournalOutcome('g','i','uncertain',null);assert(Object.isFrozen(value));assert.equal(value.providerId,null);assert.equal(I_MortalJournalOutcome('g','i','uncertain','public-order').providerId,'public-order');});
test('outcome scope and state never coerce active inputs',()=>{let reads=0;const active={toString(){reads++;return 'public';}};
 for(const args of [[active,'i','submitted','ref'],['g',active,'submitted','ref'],['g','i',active,'ref'],['g','i','submitted',active],['g\n','i','submitted','ref']])assert.throws(()=>I_MortalJournalOutcome(...args));assert.equal(reads,0);
});

test('reconciliation validates primitive account grant and provider scope without hooks',()=>{let reads=0;const active={toString(){reads++;return 'public';}};for(const args of [[active,'g','p','open'],['a',active,'p','open'],['a','g',active,'open'],['a','g','p',active],['a\n','g','p','open'],['a','g','p','unknown']])assert.throws(()=>I_MortalJournalReconciliation(...args),/INVALID_ORDER_RECONCILIATION/);assert.equal(reads,0);});
test('reconciliation accepts only explicit observed states with immutable scope',()=>{for(const status of ['open','closed','canceled','expired','rejected']){const row=I_MortalJournalReconciliation('a','g','p',status);assert(Object.isFrozen(row));assert.deepEqual(row,{accountId:'a',grantId:'g',providerId:'p',status});}});
