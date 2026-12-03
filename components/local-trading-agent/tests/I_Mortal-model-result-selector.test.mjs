import test from 'node:test';import assert from 'node:assert/strict';
import {projectModelToolResult as project} from '../src/model-tool-results.mjs';
test('I_Mortal account result selector never invokes getters or proxy traps',()=>{
 let touched=0;
 const getter={get section(){touched++;return 'pnl';}};
 const proxy=new Proxy({section:'pnl'},{get(){touched++;return 'pnl';},getPrototypeOf(){touched++;return Object.prototype;}});
 const inherited=Object.create({section:'pnl'});
 for(const args of [getter,proxy,inherited])assert.throws(()=>project('account_data',args,{total:'1'}),/^Error: CHAT_DATA_UNAVAILABLE$/);
 assert.equal(touched,0);
});
test('I_Mortal result projection rejects hidden fields and array entries',()=>{
 const hidden={};Object.defineProperty(hidden,'total',{value:'PUBLIC_FIXTURE_NOT_APPROVED',enumerable:false});
 assert.throws(()=>project('account_data',{section:'pnl'},hidden),/^Error: CHAT_DATA_UNAVAILABLE$/);
 const rows=[{symbol:'ETH'}];Object.defineProperty(rows,'0',{value:rows[0],enumerable:false});
 assert.throws(()=>project('market_search',{}, {listings:rows}),/^Error: CHAT_DATA_UNAVAILABLE$/);
});
