import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const bundled=JSON.parse(await readFile(new URL('data/network-catalog.json',root),'utf8'));
const calls=[];
globalThis.fetch=async url=>{
 calls.push(url);
 if(url==='/market/networks')throw Error('Fixture: API unavailable');
 assert.equal(url,'/data/network-catalog.json');
 return {ok:true,json:async()=>bundled};
};
const {loadNetworkDirectory}=await import(new URL('network-directory.mjs',root));
const [first,second]=await Promise.all([loadNetworkDirectory(),loadNetworkDirectory()]);
assert.equal(first,second);
assert.equal(first.length,226);
assert.equal(new Set(first.map(n=>n.id)).size,first.length);
assert(first.some(n=>n.id==='bitcoin'));
assert(first.some(n=>n.id==='solana'));
assert.deepEqual(calls,['/market/networks','/data/network-catalog.json']);
// Aliases and malformed provider rows cannot create duplicate network options.
globalThis.fetch=async()=>({ok:true,json:async()=>[
 {id:'ethereum',name:'Ethereum'}, {id:'eth',name:'Ethereum duplicate'},
 {id:'base',name:' Base '}, {id:'BASE',name:'Invalid uppercase ID'},
 {id:'bad.example',name:'Invalid'}, {id:'duplicate-name',name:'base'}
]});
const independent=await import(new URL('network-directory.mjs?dedup-test',root));
assert.deepEqual((await independent.loadNetworkDirectory()).map(n=>[n.id,n.name]),[['eth','Ethereum'],['base','Base']]);
console.log('Passed network catalog outage fallback: all 226 bundled networks, shared request, canonical deduplication. Catalog coverage does not activate execution.');
