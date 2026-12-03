import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {readFile} from 'node:fs/promises';
import {transactionExplorer} from '../account-authentication-host/wwwroot/transaction-explorer.mjs';

const root=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const w=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://localhost/wallet.html'}).window;
for(const key of ['window','document','location','localStorage','CustomEvent','Event'])globalThis[key]=key==='window'?w:w[key];
const $=id=>document.getElementById(id);
const dialog=$('transaction-receipt-dialog');
dialog.showModal??=function(){this.setAttribute('open','');};
dialog.close??=function(){this.removeAttribute('open');this.dispatchEvent(new Event('close'));};
const hash='0x'+'a'.repeat(64);
const blockHash='0x'+'c'.repeat(64);
const catalog=JSON.parse(await readFile(new URL('exchange-catalog.json',root),'utf8'));
const uniswap=catalog.providers.find(exchange=>exchange.id==='uniswap');
const uniswapNetworks={...uniswap.networkChainIds,'Unichain Sepolia (testnet)':1301,
 'Base Sepolia (testnet)':84532,'Ethereum Sepolia (testnet)':11155111,
 'Monad Testnet':10143,'Celo Alfajores (testnet)':44787,'Arbitrum Sepolia (testnet)':421614,
 'OP Sepolia (testnet)':11155420,'Zora Sepolia (testnet)':999999999};
const rows=['swap','send','receive','sell','buy'].map(type=>({
 id:type,type,status:'confirmed',network:'Base',asset:'ETH',amount:'1',direction:type==='receive'?'in':'out',
 createdAt:1000,reference:hash,origin:'manual',mode:'live',fees:[],
 chainSettlement:{chainId:'8453',transactionHash:hash,blockNumber:5,blockHash,confirmedAt:2000},
 ...(['send','receive'].includes(type)?{asset:'USDC',tokenContract:'0x'+'b'.repeat(40)}:{}),
}));
const uniswapRows=Object.entries(uniswapNetworks).map(([network,chainId])=>({
 ...rows[0],id:'uniswap-'+chainId,venue:'uniswap',network,origin:'agent',
 tokenContract:'0x'+'d'.repeat(40),counterAsset:'USDC',counterAmount:'1000',counterTokenContract:'0x'+'e'.repeat(40),
 chainSettlement:{...rows[0].chainSettlement,chainId:String(chainId)},
 ...([1,8453,42161].includes(chainId)?{fees:[{kind:'network',status:'charged',asset:'ETH',network,
  amount:chainId===8453?'0.000207':'0.0002',reference:hash}]}:{}),
}));
const excluded=[
 {...rows[0],id:'failed',status:'failed'},
 {...rows[0],id:'pending',status:'pending'},
 {...rows[0],id:'paper',mode:'paper'},
 {...rows[0],id:'exchange-only',reference:'order-123',chainSettlement:undefined},
 {...rows[0],id:'missing-block',chainSettlement:{chainId:'8453',transactionHash:hash}},
 {...rows[0],id:'cached'},
];
let listener,sync='verified-source';
const calls=[];
globalThis.fetch=()=>assert.fail('The verified history page does not read server history');
w.chrome={webview:{addEventListener:(_,callback)=>{listener=callback;},postMessage:request=>{
 calls.push(request);
 const first=request.payload.page===1;
 const transactions=first?[...rows,...excluded]:uniswapRows;
 queueMicrotask(()=>listener({data:{channel:request.channel,id:request.id,ok:true,result:{
  transactions,hasMore:first,synchronization:sync,
  verifiedSettlementIds:sync==='verified-source'?transactions.filter(row=>!['pending','cached','paper'].includes(row.id)).map(row=>row.id):[],
 }}}));
}}};
await import(new URL('wallet-transactions.js',root));
const tick=()=>new Promise(resolve=>setTimeout(resolve,0));
$('activity').hidden=false;
w.dispatchEvent(new Event('imortal-transactions-open'));await tick();await tick();
assert.equal($('transaction-history').children.length,rows.length);
$('transactions-more').click();await tick();await tick();
assert.equal($('transaction-history').children.length,rows.length+uniswapRows.length);
assert.equal($('transaction-receipt-content').children.length,0);
for(const type of ['Swap','Send','Receive','Sell','Buy'])assert.match($('transaction-history').textContent,new RegExp(type));
assert.ok(uniswap.networks.length>0);
assert.deepEqual(Object.keys(uniswap.networkChainIds).sort(),[...uniswap.networks].sort());
for(const [network,chainId] of Object.entries(uniswapNetworks)){
 const button=[...$('transaction-history').children].find(row=>row.querySelector('small').textContent.includes('Uniswap · '+network+' · Confirmed'));
 assert.ok(button,'Missing verified Uniswap row for '+network);
 button.click();
 const receipt=$('transaction-receipt-content');
 assert.equal(dialog.open,true);
 assert.ok(receipt.textContent.includes('Chain ID '+chainId+' · Block 5'));
 assert.match(receipt.textContent,/1 ETH → 1000 USDC/);
 assert.match(receipt.textContent,/Input token contract/);
 assert.match(receipt.textContent,/Output token contract/);
 if(chainId===1)assert.match(receipt.textContent,/0\.0002 ETH · Deducted \/ confirmed · Ethereum/);
 if(chainId===8453)assert.match(receipt.textContent,/0\.000207 ETH · Deducted \/ confirmed · Base/);
 if(chainId===42161)assert.match(receipt.textContent,/0\.0002 ETH · Deducted \/ confirmed · Arbitrum/);
 const actual=receipt.querySelector('a');
 const expected=transactionExplorer({chainId:String(chainId),transactionHash:hash});
 assert.ok(expected,'Missing explorer for '+network);
 assert.equal(actual.href,expected.url);
 assert.equal(actual.rel,'noopener noreferrer');
 $('transaction-receipt-close').click();
}
$('transactions-type').value='send';
$('transactions-type').dispatchEvent(new Event('change'));
assert.equal($('transaction-history').children.length,1);
$('transaction-history').firstElementChild.click();
assert.match($('transaction-receipt-content').textContent,/Send/);
assert.match($('transaction-receipt-content').textContent,/USDC/);
assert.ok($('transaction-receipt-content').textContent.includes('0x'+'b'.repeat(40)));
$('transaction-receipt-close').click();
$('transactions-type').value='receive';
$('transactions-type').dispatchEvent(new Event('change'));
assert.equal($('transaction-history').children.length,1);
$('transaction-history').firstElementChild.click();
assert.equal(dialog.open,true);
assert.match($('transaction-receipt-content').textContent,/Receive/);
assert.match($('transaction-receipt-content').textContent,/Block 5/);
assert.ok($('transaction-receipt-content').textContent.includes(blockHash));
assert.match($('transaction-receipt-content').textContent,/Token contract/);
assert.ok($('transaction-receipt-content').textContent.includes(hash));
const explorer=$('transaction-receipt-content').querySelector('a');
assert.equal(explorer.href,'https://basescan.org/tx/'+hash);
assert.equal(explorer.rel,'noopener noreferrer');
$('transaction-receipt-close').click();
assert.equal(dialog.open,false);
$('transaction-history').firstElementChild.click();
sync='unavailable';
w.dispatchEvent(new Event('imortal-transactions-updated'));await tick();await tick();
assert.equal(dialog.open,false);
assert.equal($('transaction-receipt-content').children.length,0);
assert.equal($('transaction-history').children.length,0);
assert.equal(calls.length,3);
assert.ok(calls.every(request=>request.method==='transaction-history'));
assert.equal(localStorage.length,0);
w.close();
console.log(`Passed ${uniswapRows.length} Uniswap networks, five completed transaction types, explorer links and removal after verification loss.`);
