import assert from 'node:assert/strict';
import {mergeListings,filterFeed,hasFreshPrice} from '../account-authentication-host/wwwroot/market-feed.mjs';
const token={source:'bankr',name:'Example',network:'base',address:'0x'+'a'.repeat(40),symbol:'SIFI',url:'https://bankr.bot/launches',priceUsd:2,observedAt:new Date().toISOString()};
const rows=mergeListings([token],[{...token,source:'geckoterminal',symbol:'sifi',address:token.address.toUpperCase().replace('0X','0x')},{...token,source:'geckoterminal',address:'0x'+'b'.repeat(40)},{...token,network:'eth'}]);
assert.equal(rows.length,3);assert.equal(filterFeed(rows,'','all','geckoterminal').length,2);
assert.equal(mergeListings([{source:'coinbase',symbol:'ETH',network:'eth',address:''}],[{source:'coinmarketcap',symbol:'ETH',network:'eth',address:'',url:'https://coinmarketcap.com/currencies/ethereum/'}]).length,1);
assert.equal(hasFreshPrice(token),true);assert.equal(hasFreshPrice({...token,priceUsd:null}),false);assert.equal(hasFreshPrice({...token,observedAt:'2020-01-01'}),false);
console.log('Passed source deduplication, exact contract/network separation, native identity and quote availability.');

const earlier={...token,priceUsd:1,observedAt:new Date(Date.now()-30000).toISOString(),detailKey:'old'};
const latest={...token,source:'geckoterminal',priceUsd:5,detailKey:'new'};
assert.equal(mergeListings([earlier],[latest])[0].priceUsd,5);
assert.equal(mergeListings([earlier],[latest])[0].detailKey,'new','Quote and exact provider lookup remain together');
assert.equal(mergeListings([latest],[earlier])[0].priceUsd,5,'Late older responses cannot roll back prices');
assert.equal(mergeListings([latest],[{...earlier,observedAt:new Date(Date.now()+60000).toISOString()}])[0].priceUsd,5,'Future dated prices cannot supersede a fresh quote');

assert.equal(filterFeed([{...token,name:'Surplus Intelligence'}],'surplus inteligence').length,1);
assert.equal(filterFeed([{...token,name:'SurplusIntelligence'}],'surplus intelligence').length,1);

const {projectListings}=await import('../account-authentication-host/wwwroot/market-feed.mjs');
const official={...token,source:'coinmarketcap',url:'https://coinmarketcap.com/currencies/example/',icon:'/market/icons/'+'a'.repeat(64)};
assert.equal(projectListings([official,{...official,network:'eth'}],'').length,1,'one project row across deployments');
assert.equal(projectListings([official,{...token,name:official.name,icon:official.icon}],'').length,1,'unconfirmed lookalike excluded');
assert.equal(projectListings([{...official,icon:null}],'').length,0,'no text-only logo-less rows');
assert.equal(projectListings([{...official,network:'eth'},official],'','base')[0].network,'base','network filter retains exact selected deployment');
assert.equal(mergeListings([{...official,icon:official.icon}],[{...token,priceUsd:8,icon:null,observedAt:new Date(Date.now()+1).toISOString()}])[0].icon,official.icon,'fresh quote cannot discard a project logo');
console.log('Passed project grouping, logo requirements, unverified lookalike exclusion and deployment separation.');

for(const address of ['0x0d01dc56dcaaca66ad901c959b4011ec','0x'+'a'.repeat(64),'EQ'+'a'.repeat(46),'0x'+'a'.repeat(64)+'::coin::COIN']){
 assert.equal(filterFeed([{...token,address},{...token,address:address+'1'}],address).length,1,'chain-specific identifiers match exactly, not by substring');
}

const move='0x'+'a'.repeat(64)+'::coin::COIN';assert.equal(filterFeed([{...token,address:move.toLowerCase()}],move).length,0,'Move type names preserve case');
