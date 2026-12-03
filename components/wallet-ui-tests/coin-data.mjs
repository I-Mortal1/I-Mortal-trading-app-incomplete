import assert from 'node:assert/strict';
import {createCoinDataReader} from '../account-authentication-host/wwwroot/coin-data.mjs';
const token={detailKey:'a'.repeat(64),network:'solana',address:'',url:'https://coinmarketcap.com/currencies/solana/',symbol:'SOL'};
let calls=0,release;const reader=createCoinDataReader(async path=>{calls++;await new Promise(r=>release=r);return {ok:true,json:async()=>({token,priceUsd:100,marketCapUsd:1000,fullyDilutedValuationUsd:2000,volume24hUsd:500})};});
const first=reader.load(token),second=reader.load(token);release();assert.deepEqual(await first,await second);assert.equal(calls,1);assert.equal(reader.peek(token).marketCapUsd,1000);await reader.load(token);assert.equal(calls,1);
assert.equal(reader.peek({...token,network:'base'}),null);
await assert.rejects(createCoinDataReader(async()=>({ok:true,json:async()=>({token:{...token,address:'other'},priceUsd:1})})).load(token),/identity/);
await assert.rejects(createCoinDataReader(async()=>({ok:true,json:async()=>({token,priceUsd:-1})})).load(token),/Invalid/);
const oldNow=Date.now;let clock=oldNow();Date.now=()=>clock;
try{const empty=createCoinDataReader(async()=>({ok:true,json:async()=>({token,priceUsd:null})}));await empty.load(token);clock+=5001;assert.equal(empty.peek(token),null);}finally{Date.now=oldNow;}
console.log('Passed public stats/detail coalescing, cached rendering, deployment isolation, invalid values and negative-cache expiry.');
