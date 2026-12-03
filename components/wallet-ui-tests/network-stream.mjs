import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {readFile} from 'node:fs/promises';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://localhost:7443/wallet.html?preview=1'}),w=dom.window;
for(const key of ['window','document','location','localStorage','sessionStorage','Event','CustomEvent','Image'])globalThis[key]=key==='window'?w:w[key];
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
Object.defineProperty(document,'hidden',{value:false});globalThis.setInterval=()=>0;
const $=id=>document.getElementById(id),calls=[],slow=[],hex=n=>n.toString(16).padStart(64,'0');
const rows=network=>Array.from({length:320},(_,i)=>({source:'coinmarketcap',network,name:`${network} coin ${i}`,symbol:`C${i}`,address:'0x'+(i+1).toString(16).padStart(40,'0'),url:`https://coinmarketcap.com/currencies/${network}-${i}/`,icon:'/market/icons/'+hex(i+1),detailKey:hex(i+(network==='base'?1000:2000)),marketRank:i+1}));
const base=rows('base'),eth=rows('eth');
let deferredThird=null,releaseThird=null;
const tick=()=>new Promise(resolve=>setTimeout(resolve,10));
async function until(predicate){const start=Date.now();while(!predicate()){if(Date.now()-start>5000)throw Error('Network stream did not settle');await tick();}}
globalThis.fetch=async path=>{
 const url=new URL(path,location.origin);calls.push(url);
 if(url.pathname==='/market/networks')return {ok:true,json:async()=>[{id:'base',name:'Base'},{id:'eth',name:'Ethereum'}]};
 if(url.pathname==='/market/prices')return {ok:true,json:async()=>[]};
 if(url.pathname==='/market/feed'&&url.searchParams.get('source')==='geckoterminal')await new Promise(resolve=>slow.push(resolve));
 let tokens=[],nextPage=null,source=url.searchParams.get('source')||'coinmarketcap';
 if(url.pathname==='/market/catalog'){
  const network=url.searchParams.get('network'),page=Number(url.searchParams.get('page'));
  if(network==='base'&&page===3){deferredThird=true;await new Promise(resolve=>releaseThird=resolve);}
  const all=network==='base'?base:eth;tokens=all.slice((page-1)*100,page*100);nextPage=page*100<all.length?page+1:null;
 }
 return {ok:true,json:async()=>({tokens,observedAt:new Date().toISOString(),sources:[{source,status:'available',nextPage}]})};
};
await import(new URL('wallet-market-search.js',root));
$('open-market-search').click();await until(()=>document.querySelector('[data-network="base"]'));
await until(()=>slow.length>0);
document.querySelector('[data-network="base"]').click();
await until(()=>document.querySelectorAll('.market-token-choice').length===100);
const first=document.querySelector('.market-token-choice');
await until(()=>calls.some(u=>u.pathname==='/market/catalog'&&u.searchParams.get('page')==='2')&&$('market-feed-count').textContent==='200 projects');
assert.equal(document.querySelector('.market-token-choice'),first,'prefetch preserves existing DOM rows');
assert.equal(document.querySelectorAll('.market-token-choice').length,100,'prefetch does not append an unbounded list');
assert.equal(first.querySelector('img').loading,'eager');
assert.equal(document.querySelectorAll('.market-token-choice')[20].querySelector('img').loading,'lazy','offscreen logos do not flood the network');
const scroll=$('market-scroll');Object.defineProperty(scroll,'scrollHeight',{value:2000});Object.defineProperty(scroll,'clientHeight',{value:600});scroll.scrollTop=1200;scroll.dispatchEvent(new Event('scroll'));
assert.equal(document.querySelectorAll('.market-token-choice').length,200,'scroll automatically reveals the prefetched page without a Show more click');
assert.equal(document.querySelector('.market-token-choice'),first,'scroll preserves existing rows');
await until(()=>deferredThird);
document.querySelector('[data-network="eth"]').click();
await until(()=>document.querySelector('.market-token-row strong')?.textContent==='eth coin 0');
releaseThird();for(const resolve of slow)resolve();await new Promise(resolve=>setTimeout(resolve,50));
assert.ok([...document.querySelectorAll('.market-token-identity strong')].every(node=>node.textContent.startsWith('eth coin')),'late previous-network pages cannot alter the selected list');
assert.equal(document.querySelector('[data-network="eth"]').getAttribute('aria-pressed'),'true');
$('search-dialog').close();dom.window.close();
console.log('Passed independent network catalog, page-ahead prefetch, automatic scroll reveal, DOM reuse, lazy logos and network cancellation.');
