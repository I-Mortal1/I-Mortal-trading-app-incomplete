import assert from 'node:assert/strict';
import {createCoinHistoryReader} from '../account-authentication-host/wwwroot/coin-history.mjs';
const token={detailKey:'a'.repeat(64),network:'base',address:'0x'+'1'.repeat(40),source:'coinmarketcap',url:'https://coinmarketcap.com/currencies/example/',symbol:'TEST'};
let calls=0,release;
const read=createCoinHistoryReader(async()=>{calls++;await new Promise(resolve=>release=resolve);return {ok:true,json:async()=>({token,range:'1d',prices:[{at:Date.now(),price:2},{at:Date.now()-1000,price:1},{at:1,price:-1}]})};});
const first=read.load(token),second=read.load(token);release();assert.deepEqual(await first,await second);assert.equal(calls,1);assert.equal((await read.load(token)).prices.length,2);assert.equal(calls,1);assert.equal(read.peek({...token,address:'0x'+'2'.repeat(40)},'1d'),null);
for(const range of ['1h','1d','1w','1m','1y','all']){
 const reader=createCoinHistoryReader(async path=>{assert.ok(path.endsWith('range='+range));return {ok:true,json:async()=>({token,range,prices:[{at:Date.now()-1000,price:1},{at:Date.now(),price:2}]})};});
 assert.equal((await reader.load(token,range)).prices.length,2);
}
await assert.rejects(createCoinHistoryReader(async()=>({ok:true,json:async()=>({token:{...token,address:'wrong'},prices:[]})})).load(token),/identity/);
await assert.rejects(read.load(token,'invalid'),/Invalid/);
console.log('Passed history coalescing, immediate cached history, deployment isolation, all six ranges and identity validation.');

const originalNow=Date.now;let clock=originalNow();Date.now=()=>clock;
try{
 const empty=createCoinHistoryReader(async()=>({ok:true,json:async()=>({token,range:'1d',prices:[]})}));
 await empty.load(token);assert.ok(empty.peek(token,'1d'));clock+=5001;assert.equal(empty.peek(token,'1d'),null);
}finally{Date.now=originalNow;}
let clockNow=Date.now(),attempt=0;const actualNow=Date.now;Date.now=()=>clockNow;
try{
 const resilient=createCoinHistoryReader(async()=>({ok:true,json:async()=>++attempt===1?{token,range:'1d',prices:[{at:clockNow-1000,price:1},{at:clockNow,price:2}],chartSource:'Verified provider'}:{token,range:'1d',prices:[],retryAfterSeconds:6}}));
 await resilient.load(token);clockNow+=31000;const recovered=await resilient.load(token);
 assert.equal(recovered.prices.length,2);assert.match(recovered.chartSource,/Cached/);assert.equal(recovered.retryAfterSeconds,6);
}finally{Date.now=actualNow;}
