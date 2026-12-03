import assert from 'node:assert/strict';import {JSDOM} from 'jsdom';import {readFile} from 'node:fs/promises';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url),dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://localhost:7443/wallet.html?preview=1'}),w=dom.window;
for(const key of ['window','document','MutationObserver'])globalThis[key]=key==='window'?w:w[key];
let calls=0;globalThis.fetch=async()=>{calls++;return {ok:true,json:async()=>[{id:'eth',name:'Ethereum'},{id:'base',name:'Base'},{id:'solana',name:'Solana'},{id:'sui-network',name:'Sui'},{id:'base',name:'Base duplicate'},{id:'evil.example',name:'Invalid'}]};};
const transaction=document.getElementById('transaction-network');transaction.append(new w.Option('Ethereum','ethereum'));
await import(new URL('wallet-networks.js',root));const tick=()=>new Promise(resolve=>setTimeout(resolve,0));await tick();await tick();
for(const id of ['transaction-network','swap-network','exchange-network']){
 const select=document.getElementById(id);assert.equal(Array.from(select.options).filter(option=>option.value==='sui-network').length,1);assert.equal(Array.from(select.options).find(option=>option.value==='sui-network').disabled,id==='exchange-network');
 assert.equal(Array.from(select.options).filter(option=>['eth','ethereum'].includes(option.value)).length,1);
}
transaction.replaceChildren(new w.Option('Bitcoin','bitcoin'));await tick();assert.equal(transaction.value,'bitcoin');assert.equal(Array.from(transaction.options).filter(option=>!option.disabled).length,5);
// Reopening Buy/Sell/Send/Receive can rebuild exactly the same base options.
// Every catalog entry must be restored even when that base signature is unchanged.
transaction.replaceChildren(new w.Option('Bitcoin','bitcoin'));await tick();await tick();
assert.equal(Array.from(transaction.options).filter(option=>!option.disabled).length,5);
assert.equal(transaction.querySelectorAll('[data-directory-network]').length,4);
await import(new URL('wallet-network-readiness.js',root));await tick();
window.dispatchEvent(new w.CustomEvent('imortal-transaction-open',{detail:{action:'receive'}}));
assert.match(document.querySelector('#transaction-network-readiness').textContent,/Live receive unavailable/);
assert.match(document.querySelector('#transaction-network-readiness').textContent,/verified receiving address/);
transaction.value='base';transaction.dispatchEvent(new w.Event('change'));
assert.match(document.querySelector('#transaction-network-readiness').textContent,/Base/);
assert.equal(document.getElementById('transaction-prepare').hidden,true,'receive must not expose a send approval action');
const {loadNetworkDirectory}=await import(new URL('network-directory.mjs',root));assert.equal((await loadNetworkDirectory()).length,4);assert.equal(calls,1);
const {filterFeed}=await import(new URL('market-feed.mjs',root));const contract='0x'+'a'.repeat(40),mint='So11111111111111111111111111111111111111112';
const rows=[{address:contract,network:'eth',name:'First',symbol:'ONE'},{address:'0x'+'b'.repeat(40),network:'eth',name:contract,symbol:'FAKE'},{address:mint,network:'solana',name:'Sol',symbol:'SOL'}];
assert.equal(filterFeed(rows,contract.toUpperCase().replace('0X','0x')).length,1);assert.equal(filterFeed(rows,mint).length,1);assert.equal(filterFeed(rows,mint.toLowerCase()).length,0);
assert.equal(document.getElementById('wallet-search').placeholder,'Search tokens, contract address.');
w.close();console.log('Passed network directory and contract search checks: shared cache, deduplication, route restrictions, dynamic selectors and exact contract matching.');
