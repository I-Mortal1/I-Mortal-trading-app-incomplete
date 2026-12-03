import assert from 'node:assert/strict';
import {createListingPriceFeed} from '../account-authentication-host/wwwroot/market-live-prices.mjs';
const tokens=Array.from({length:123},(_,i)=>({detailKey:i.toString(16).padStart(64,'0')}));let requests=0,active=0,maxActive=0;const received=new Map();
const feed=createListingPriceFeed({getTokens:()=>tokens,isOpen:()=>true,onQuotes:quotes=>{for(const q of quotes)received.set(q.key,q);},fetcher:async url=>{
 requests++;active++;maxActive=Math.max(maxActive,active);await new Promise(resolve=>setTimeout(resolve,1));active--;
 const keys=new URL(url,'https://localhost').searchParams.get('keys').split(',');assert.ok(keys.length<=50);
 return {ok:true,json:async()=>keys.map(key=>({key,status:'live',priceUsd:1,observedAt:new Date().toISOString()}))};
}});
await feed.refresh();assert.equal(requests,3);assert.equal(received.size,123);assert.ok(maxActive<=2);
received.clear();await feed.refresh();assert.equal(requests,3);assert.equal(received.size,123,'Cached quotes restored when listings are rerendered');
let release,updates=0;const cancelled=createListingPriceFeed({getTokens:()=>tokens.slice(0,1),isOpen:()=>true,onQuotes:()=>updates++,fetcher:()=>new Promise(resolve=>{release=()=>resolve({ok:true,json:async()=>[{key:tokens[0].detailKey,status:'live',priceUsd:1}]});})});
const pending=cancelled.refresh();cancelled.stop();release();await pending;assert.equal(updates,0,'Closed or replaced search cannot receive old quotes');
let missing;const omitted=createListingPriceFeed({getTokens:()=>tokens.slice(0,1),isOpen:()=>true,onQuotes:quotes=>{missing=quotes[0];},fetcher:async()=>({ok:true,json:async()=>[]})});await omitted.refresh();assert.equal(missing.status,'unavailable');
console.log('Passed pricing for all loaded pages, bounded batches/concurrency, cached rerenders, cancellation and omitted-price status.');
