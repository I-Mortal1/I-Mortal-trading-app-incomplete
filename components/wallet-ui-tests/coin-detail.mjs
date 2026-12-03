import assert from 'node:assert/strict';import {JSDOM} from 'jsdom';import {readFile} from 'node:fs/promises';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url),dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://localhost:7443/wallet.html?preview=1'}),w=dom.window;
for(const key of ['window','document','location','localStorage','Event','CustomEvent'])globalThis[key]=key==='window'?w:w[key];
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};Object.defineProperty(document,'hidden',{value:false});globalThis.setInterval=()=>0;
const token={name:'Ether',symbol:'ETH',network:'eth',address:'',source:'coinmarketcap',url:'https://coinmarketcap.com/currencies/ethereum/',detailKey:'a'.repeat(64),priceUsd:125,icon:null};let mismatch=false,requests=[];let copied=null,copyFails=false;Object.defineProperty(globalThis,'navigator',{configurable:true,value:{clipboard:{writeText:async text=>{if(copyFails)throw Error('Permission denied');copied=text;}}}});
globalThis.fetch=async path=>{requests.push(path);return{ok:true,json:async()=>({token:{...token,detailKey:mismatch?'b'.repeat(64):token.detailKey},priceUsd:125,marketCapUsd:1000,fullyDilutedValuationUsd:2000,volume24hUsd:300,high52wUsd:null,low52wUsd:null,prices:[{at:Date.now()-3600000,price:100},{at:Date.now(),price:125}],networks:[{id:'eth',name:'Ethereum',icon:'/market/icons/'+'c'.repeat(64),address:''},{id:'eth',name:'Ethereum duplicate',icon:null,address:''}],links:[{label:'Website',url:'javascript:alert(1)'},{label:'Explorer',url:'https://etherscan.io/'},{label:'Twitter',url:'https://x.com/ethereum'}],description:'Public reference',chartSource:'CoinGecko',notes:['Fixture coverage'],observedAt:new Date().toISOString()})};};
let chartRect={width:720,height:240,left:0};document.getElementById('coin-chart-svg').getBoundingClientRect=()=>chartRect;
await import(new URL('wallet-coin-detail.js',root));const $=id=>document.getElementById(id),tick=()=>new Promise(resolve=>setTimeout(resolve,0)),open=()=>window.dispatchEvent(new CustomEvent('imortal-coin-detail-open',{detail:token}));
open();await tick();assert.equal($('coin-dialog').open,true);assert.equal($('coin-title').textContent,'Ether');assert.match($('coin-price').textContent,/125/);assert.notEqual($('coin-chart-line').getAttribute('d'),'');assert.match($('coin-price-change').textContent,/25.00%/);assert.equal($('coin-balance').textContent,'—');assert.match($('coin-position-status').textContent,/Sign in/);assert.equal(document.querySelectorAll('#coin-links a').length,2);assert.equal(document.querySelector('#coin-links a[href^="javascript:"]'),null);assert.equal(document.querySelectorAll('[data-coin-range]').length,6);assert.equal($('coin-high').textContent,'—');
assert.equal(document.querySelectorAll('#coin-price-axis text').length,5);
assert.equal(document.querySelector('#coin-price-axis text').textContent,'$125.00');
assert.equal(document.querySelector('#coin-price-axis text:last-child').textContent,'$100.00');
const requestsBeforeResize=requests.length;
for(const width of [300,520,260,720]){
 chartRect={width,height:220,left:0};w.dispatchEvent(new w.Event('resize'));
 assert.equal($('coin-chart-svg').getAttribute('viewBox'),`0 0 ${width} 220`);
 assert.equal($('coin-chart-cursor').getAttribute('y2'),'220');
 const line=$('coin-chart-line').getAttribute('d');assert.match(line,/^M8\.00 200\.00/);assert.ok(line.endsWith('20.00'));
 assert.ok(Number(document.querySelector('#coin-price-axis text').getAttribute('x'))<width);
 $('coin-chart-svg').dispatchEvent(new w.MouseEvent('pointermove',{clientX:8}));assert.match($('coin-chart-readout').textContent,/100/);
}
assert.equal(requests.length,requestsBeforeResize,'resizing must not refetch market data');

assert.equal(new URL($('coin-tradingview').href).searchParams.get('symbol'),'BITSTAMP:ETHUSD');
assert.equal($('coin-tradingview').textContent,'');

assert.equal(document.querySelectorAll('#coin-networks [data-network]').length,1);assert.equal(document.querySelectorAll('#coin-networks img').length,1);assert.equal(document.querySelector('#coin-networks [data-network]').getAttribute('aria-label'),'Ethereum');assert.equal(document.querySelector('#coin-networks [data-network]').textContent,'');
const networkImage=document.querySelector('#coin-networks img');networkImage.dispatchEvent(new w.Event('error'));assert.equal(document.querySelector('#coin-networks [data-network]').hidden,true);assert.equal(document.querySelector('#coin-networks [data-network-empty]').hidden,false);
document.querySelector('[data-coin-range="1h"]').click();await tick();assert.ok(requests.at(-1).endsWith('range=1h'));assert.equal(document.querySelector('[data-coin-range="1h"]').getAttribute('aria-pressed'),'true');
assert.equal($('copy-coin-contract').hidden,true);
$('coin-dialog').close();token.address='0x'+'1'.repeat(40);open();await tick();assert.equal($('copy-coin-contract').hidden,false);$('copy-coin-contract').click();await tick();assert.equal(copied,token.address);assert.match($('coin-contract-copy-status').textContent,/copied/);
copyFails=true;$('copy-coin-contract').click();await tick();assert.match($('coin-contract-copy-status').textContent,/manually/);copyFails=false;
$('coin-more').click();assert.equal($('coin-more-menu').hidden,false);let action;window.addEventListener('imortal-market-token-action',event=>{action=event.detail;});document.querySelector('[data-coin-action="send"]').click();assert.equal(action.action,'send');assert.equal(action.token.detailKey,token.detailKey);assert.equal($('coin-dialog').open,false);
token.url='https://coinmarketcap.com/currencies/a-different-ether/';open();await tick();
assert.equal($('coin-tradingview').hasAttribute('href'),false);assert.equal($('coin-tradingview').getAttribute('aria-disabled'),'true');
$('coin-dialog').close();assert.equal(document.querySelectorAll('#coin-price-axis text').length,0);assert.equal($('coin-tradingview').hasAttribute('href'),false);
token.detailKey='d'.repeat(64);mismatch=true;open();await tick();assert.match($('coin-detail-status').textContent,/identity/);assert.equal($('coin-chart-line').getAttribute('d'),'');$('coin-dialog').close();// Chart rendering must not wait for slow descriptions/statistics.
mismatch=false;token.detailKey='e'.repeat(64);const originalFetch=globalThis.fetch;let releaseMetadata;
globalThis.fetch=async path=>{if(path.includes('/history?')||path.endsWith('/stats'))return originalFetch(path);await new Promise(resolve=>releaseMetadata=resolve);return originalFetch(path);};
open();await tick();assert.notEqual($('coin-chart-line').getAttribute('d'),'','chart appears while metadata remains pending');assert.match($('coin-market-cap').textContent,/1,000/,'statistics do not wait for descriptive metadata');
releaseMetadata();await tick();$('coin-dialog').close();
const beforeCachedOpen=requests.length;open();assert.notEqual($('coin-chart-line').getAttribute('d'),'','cached history renders synchronously on reopen');assert.match($('coin-market-cap').textContent,/1,000/,'cached statistics render immediately');await tick();assert.equal(requests.length,beforeCachedOpen,'reopen reuses public metadata and stats');
await tick();$('coin-dialog').close();globalThis.fetch=originalFetch;
w.close();console.log('Passed coin detail UI checks: chart, ranges, stats, safe links, account placeholders, actions and identity mismatch.');
