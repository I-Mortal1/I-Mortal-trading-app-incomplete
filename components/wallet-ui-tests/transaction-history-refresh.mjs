import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {readFile} from 'node:fs/promises';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const w=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://localhost/wallet.html'}).window;
for(const key of ['window','document','location','localStorage','CustomEvent','Event'])globalThis[key]=key==='window'?w:w[key];
const $=id=>document.getElementById(id),tick=()=>new Promise(resolve=>setTimeout(resolve,0));
const hash='0x'+'b'.repeat(64);
const row=id=>({id,type:'swap',status:'confirmed',network:'Ethereum',asset:'ETH',amount:id==='older'?'2':'1',direction:'out',
 reference:hash,createdAt:1000,origin:'agent',mode:'live',fees:[],
 chainSettlement:{chainId:'1',transactionHash:hash,blockNumber:12,blockHash:'0x'+'c'.repeat(64)}});
let listener,heldPage=0,release,firstId='first',olderVerified=true,secondHasMore=false,invalidPage=0;
const requested=[];
const dialog=$('transaction-receipt-dialog');
dialog.showModal??=function(){this.setAttribute('open','');};
dialog.close??=function(){this.removeAttribute('open');this.dispatchEvent(new Event('close'));};
globalThis.fetch=()=>assert.fail('No external or server read expected');
w.chrome={webview:{addEventListener:(_,callback)=>{listener=callback;},postMessage:request=>{
 const page=request.payload.page,transactions=[row(page===1?firstId:page===2?'older':'oldest')];
 requested.push(page);
 const reply=()=>listener({data:{channel:request.channel,id:request.id,ok:true,result:{
  transactions,hasMore:page===1||page===2&&secondHasMore,synchronization:'verified-source',
  verifiedSettlementIds:page===invalidPage?['unmatched-id']:page===2&&!olderVerified?[]:transactions.map(item=>item.id),
 }}});
 if(page===heldPage)release=reply;else queueMicrotask(reply);
}}};
await import(new URL('wallet-transactions.js',root));
$('activity').hidden=false;
w.dispatchEvent(new Event('imortal-transactions-open'));await tick();await tick();
assert.equal($('transaction-history').children.length,1);
$('transactions-more').click();await tick();await tick();
assert.equal($('transaction-history').children.length,2);
$('transaction-history').lastElementChild.click();
assert.equal(dialog.open,true);
assert.match($('transaction-receipt-content').textContent,/2 ETH/);
firstId='fresh';
heldPage=2;
w.dispatchEvent(new Event('imortal-transactions-updated'));await tick();
assert.equal($('transaction-history').children.length,0,'partial refresh does not publish old or partial evidence');
assert.equal(dialog.open,true);
assert.equal($('transaction-receipt-content').querySelector('a'),null);
assert.match($('transaction-receipt-content').textContent,/Checking blockchain settlement/);
release();heldPage=0;await tick();await tick();
assert.equal($('transaction-history').children.length,2);
assert.equal(dialog.open,true);
assert.match($('transaction-receipt-content').textContent,/2 ETH/);
assert.deepEqual(requested,[1,2,1,2]);

olderVerified=false;
$('transactions-refresh').click();await tick();await tick();
assert.equal(dialog.open,false,'older receipt closes after settlement is no longer verified');
assert.equal($('transaction-history').children.length,1);
assert.deepEqual(requested.slice(-2),[1,2]);

olderVerified=true;secondHasMore=true;
$('transactions-refresh').click();await tick();await tick();
heldPage=3;
$('transactions-more').click();await tick();
w.dispatchEvent(new Event('imortal-transactions-updated'));
w.dispatchEvent(new Event('imortal-transactions-updated'));
assert.equal($('transaction-history').children.length,0,'update while loading invalidates current display');
heldPage=0;release();await tick();await tick();
assert.deepEqual(requested.slice(-4),[3,1,2,3],'multiple updates queue a single refresh');
assert.equal($('transaction-history').children.length,3);

invalidPage=2;
$('transactions-refresh').click();await tick();await tick();
assert.deepEqual(requested.slice(-2),[1,2],'malformed verification stops the batch');
assert.equal($('transaction-history').children.length,0);
assert.equal($('transactions-more').hidden,true);
assert.match($('transactions-status').textContent,/temporarily unavailable/);

invalidPage=0;heldPage=1;
w.dispatchEvent(new Event('imortal-transactions-updated'));await tick();
w.dispatchEvent(new Event('imortal-transactions-updated'));
const beforeLoss=requested.length;
w.dispatchEvent(new Event('imortal-account-access-lost'));release();await tick();await tick();
assert.equal($('transaction-history').children.length,0,'late history response cannot cross account loss');
assert.equal(requested.length,beforeLoss,'account loss discards a queued refresh');
assert.equal(localStorage.length,0);
w.close();
console.log('Passed multipage verification, receipt refresh, queued updates, malformed-page denial and account isolation.');
