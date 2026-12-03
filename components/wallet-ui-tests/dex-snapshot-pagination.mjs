import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {discoverTradingPairs} from '../account-authentication-host/wwwroot/trading-pair-selection.mjs';
const web=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const index=JSON.parse(await readFile(new URL('dex-market-snapshots.json',web)));
const entries=index.pages.filter(p=>p.exchangeId==='raydium'&&p.network==='Solana');
assert(entries.length>1,'Raydium preview must expose subsequent pages');
const fetchImpl=async(path,options)=>{
 assert.equal(options.credentials,'omit');assert.equal(options.redirect,'error');
 const value=JSON.parse(await readFile(new URL(path.slice(1),web)));
 return {ok:true,json:async()=>value};
};
const cursors=new Set(),ids=new Set();let cursor=null,total=0,last;
for(let n=0;n<entries.length;n++){
 assert(!cursors.has(cursor),'snapshot cursor repeated');cursors.add(cursor);
 last=await discoverTradingPairs({exchangeId:'raydium',network:'Solana',cursor,preview:true,fetchImpl});
 assert.equal(last.executionAuthorized,false);assert(last.items.length>0);
 assert(last.items.some(p=>!ids.has(p.id)),'snapshot repeated an entire page');
 for(const pair of last.items)ids.add(pair.id);
 total+=last.items.length;cursor=last.nextCursor;
 if(cursor===null){assert.equal(n+1,entries.length);break;}
}
if(cursor!==null){
 assert.equal(last.coverage,'preview-partial-page-budget');
 assert.match(last.message,/not the full market universe/);
 const unavailable=await discoverTradingPairs({exchangeId:'raydium',network:'Solana',cursor,preview:true,fetchImpl});
 assert.equal(unavailable.coverage,'unavailable');assert.equal(unavailable.items.length,0);
}
console.log(`Passed Raydium snapshot traversal: ${cursors.size} pages, ${total} rows, ${ids.size} unique instruments; no execution authorization.`);
