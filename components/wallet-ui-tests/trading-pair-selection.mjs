import assert from 'node:assert/strict';import {JSDOM} from 'jsdom';import {readFile} from 'node:fs/promises';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url),catalog=JSON.parse(await readFile(new URL('exchange-catalog.json',root),'utf8'));
const dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://localhost/wallet.html'}),w=dom.window;
for(const key of ['window','document','location','Event','CustomEvent','Option'])globalThis[key]=key==='window'?w:w[key];
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
let calls=[],release,hold=false,metadataRequests=[],linkResult=null,linkStatus=null,nativeFails=false, connections=null;
const deferredMethods=new Set(), deferredReplies=new Map();
const native={postMessage:async message=>{calls.push(message);
if(deferredMethods.has(message.method))return new Promise(resolve=>{
 deferredReplies.set(message.method,result=>resolve({channel:message.channel,id:message.id,ok:true,result}));
});
if(nativeFails)throw Error('untrusted native transport message');if(message.method==='disconnect')return {channel:message.channel,id:message.id,ok:false,error:'TEE_PROTECTED_EXECUTION_UNCERTAIN'};if(message.method==='status')return {channel:message.channel,id:message.id,ok:true,result:connections};if(message.method==='cex-link-status'&&linkStatus!==null)
 return {channel:message.channel,id:message.id,ok:true,result:linkStatus};
if(message.method==='cex-link-existing'&&linkResult!==null)
 return {channel:message.channel,id:message.id,ok:true,result:linkResult};
const result={channel:message.channel,id:message.id,ok:true,result:{connected:true,mode:'live',exchangeId:message.payload.exchangeId,market:message.payload.market,marketRef:message.payload.marketRef}};return hold?new Promise(resolve=>release=()=>resolve(result)):result;}};
globalThis.imortalLinuxTrading=w.imortalLinuxTrading=native;
const row=(char,market)=>({id:char.repeat(64),market,kind:'pool',instrument:'pool-'+char,tokenIn:'address-'+char,tokenOut:'usdc-address'});
let prepareCalls=0, prepareReads=0, prepareFails=false, marketFails=false;
globalThis.fetch=async (url,options)=>{assert.notEqual(url,'/exchange-catalog.json');
 if(url==='/auth/web/csrf')return {ok:true,json:async()=>({token:'fixture-token'})};
 if(url==='/auth/web/exchanges/prepare'){
  prepareCalls++;
  assert.deepEqual(JSON.parse(options.body),{exchangeId:'kraken',network:catalog.providers.find(provider=>provider.id==='kraken').networks[0]});
  if(prepareFails)throw Error('untrusted transport message');
  return {ok:true,json:async()=>{prepareReads++;return {name:'untrusted plan',requirements:['untrusted instructions']};}};
 }
const p=new URL(url,'https://localhost').searchParams;metadataRequests.push(Object.fromEntries(p));if(marketFails)throw Error('untrusted market transport message');return {ok:true,json:async()=>({exchangeId:p.get('exchangeId'),network:p.get('network'),items:p.has('cursor')?[row('c','WBTC/USDC')]:[row('a','ETH/USDC'),row('b','ETH/USDT')],nextCursor:p.has('cursor')?null:'next-page',coverage:'provider-pool-index',message:'Fixture provider index only.',executionAuthorized:false})};};
const {exchangeProviderSelection}=await import(new URL('exchange-connection-routes.mjs',root));
assert.deepEqual(exchangeProviderSelection,catalog.providers.map(({id,name,category,networks,networkLabels={}})=>({id,name,category,networks,networkLabels})));
await import(new URL('exchange-scanner.js',root));const $=id=>document.getElementById(id),tick=()=>new Promise(r=>setTimeout(r,0));const change=async(id,value)=>{$(id).value=value;$(id).dispatchEvent(new Event('change'));await tick();};
$('connect-exchange').click();
assert.equal(document.querySelectorAll('#exchange-link-account').length,1);
assert.equal($('exchange-link-account').parentElement,$('exchange-dialog').lastElementChild);
assert($('exchange-link-account').parentElement.classList.contains('exchange-link-footer'));
for(const [kind,provider]of [['cex','kraken'],['dex','uniswap'],['hyper','hyperliquid']]){document.querySelector(`[data-exchange-kind="${kind}"]`).click();await change('exchange-provider',provider);assert.equal($('exchange-docs').href,catalog.providers.find(row=>row.id===provider).docs);await change('exchange-trading-mode','live');assert.equal($('exchange-trading-pair').value,'');assert.equal($('exchange-link-account').disabled,kind!=='cex');assert([...$('exchange-trading-pair').options].some(o=>o.text.includes('/USDC')));const value=$('exchange-trading-pair').options[1].value;await change('exchange-trading-pair',value);await change('exchange-trade-expiry','2h');assert.equal($('exchange-trading-pair').value,value);if(kind==='dex'){assert(![...$('exchange-network').options].some(o=>o.text==='Hyperliquid'));assert([...$('exchange-provider').options].every(o=>o.value!=='hyperliquid'));}if(kind==='hyper')assert.match($('exchange-network').selectedOptions[0].text,/HyperCore mainnet/);}
document.querySelector('[data-exchange-kind="cex"]').click();
for(const provider of catalog.providers.filter(p=>p.category==='cex')){
 await change('exchange-provider',provider.id); assert.equal($('exchange-docs').href,provider.docs);
 assert.match($('exchange-credentials').textContent,/only in protected native enrollment/);
 assert.doesNotMatch($('exchange-credentials').textContent,/untrusted credential label/);
 assert.equal($('exchange-provider-note').textContent,provider.note);
 assert.match($('exchange-requirements').textContent,/Credential binding through attested native enrollment/);
 assert.doesNotMatch($('exchange-requirements').textContent,/untrusted setup step/);
 assert.equal($('exchange-trading-pair').value,'');
 assert.equal($('exchange-link-account').textContent,'Link account');
 assert.equal($('exchange-link-account').hidden,false);
 assert.equal($('exchange-link-account').disabled,false);
 $('exchange-link-account').click();
 await tick();
 assert.equal(calls.at(-1).method,'cex-link-existing');
 assert.deepEqual(calls.at(-1).payload,{exchangeId:provider.id});
 assert.match($('exchange-scan-status').textContent,/No link was confirmed/);
}
await change('exchange-provider','kraken');
$('exchange-check').click();await tick();
assert.equal(prepareCalls,1);
assert.equal(prepareReads,0);
assert.match($('exchange-scan-status').textContent,/requires protected native authorization/);
prepareFails=true;
$('exchange-check').click();await tick();
assert.equal(prepareCalls,2);
assert.equal($('exchange-scan-status').textContent,'Unable to prepare this exchange connection.');

linkResult={exchangeId:'coinbase',setupStarted:true};
$('exchange-link-account').click();
await tick();
assert.match($('exchange-scan-status').textContent,/No link was confirmed/);
linkResult={exchangeId:'kraken',setupStarted:true};
let statusPoll;
const realSetTimeout=globalThis.setTimeout;
globalThis.setTimeout=(fn, delay, ...args)=>{
 if(delay===5000){statusPoll=fn;return undefined;}
 return realSetTimeout(fn,delay,...args);
};
try{
 $('exchange-link-account').click();
 await tick();
 assert.match($('exchange-scan-status').textContent,/Finish Kraken authorization/);
 assert.equal(typeof statusPoll,'function');
 linkStatus={exchangeId:'kraken',status:'linked'};
 await statusPoll();
 assert.equal(calls.at(-1).method,'cex-link-status');
 assert.deepEqual(calls.at(-1).payload,{exchangeId:'kraken'});
 assert.match($('exchange-scan-status').textContent,/Kraken account linked/);
}finally{globalThis.setTimeout=realSetTimeout;}
linkResult=null;
linkStatus=null;
document.querySelector('[data-exchange-kind="dex"]').click();await change('exchange-provider','uniswap');await change('exchange-trading-mode','live');await change('exchange-trading-pair','a'.repeat(64));$('exchange-link-account').click();await tick();assert.equal(calls.at(-1).payload.market,'ETH/USDC');assert.equal(calls.at(-1).payload.marketRef,'a'.repeat(64));assert.equal(calls.at(-1).payload.tradeExpiry,'2h');
w.dispatchEvent(new w.Event('imortal-agent-stop-started'));
w.dispatchEvent(new w.Event('imortal-agent-stop-started'));
w.dispatchEvent(new w.Event('imortal-agent-stop-finished'));
const beforeStopActions=calls.length;
$('exchange-link-account').click();
$('exchange-authorize').click();
await tick();
assert.equal(calls.length,beforeStopActions);
assert.match($('exchange-scan-status').textContent,/Wait for Stop Active Trade/);
w.dispatchEvent(new w.Event('imortal-agent-stop-finished'));
nativeFails=true;
$('exchange-link-account').click();await tick();
assert.equal($('exchange-scan-status').textContent,'The native app did not confirm a live exchange connection.');
$('exchange-agent-stop').click();await tick();
assert.match($('exchange-scan-status').textContent,/could not confirm that active trading stopped/);
assert.equal($('exchange-agent-stop').disabled,false);
nativeFails=false;
hold=true;$('exchange-link-account').click();await tick();await change('exchange-trading-pair','b'.repeat(64));release();await tick();assert(!/live connection verified/.test($('exchange-scan-status').textContent));
$('exchange-pair-more').click();await tick();assert.equal($('exchange-trading-pair').options.length,4);assert.equal($('exchange-pair-more').hidden,true);assert.equal(metadataRequests.at(-1).cursor,'next-page');
assert.equal($('exchange-pair-source').textContent,'3 provider instruments loaded.');
marketFails=true;
$('exchange-pair-refresh').click();await tick();
assert.equal($('exchange-pair-source').textContent,'Market data could not be loaded for this exchange and network.');
assert.equal($('exchange-trading-pair').options.length,1);
marketFails=false;
await change('exchange-network','Base');assert.equal($('exchange-trading-pair').value,'');assert.equal(metadataRequests.at(-1).network,'Base');assert($('exchange-link-account').disabled);await change('exchange-provider','curve');assert.equal(metadataRequests.at(-1).exchangeId,'curve');assert.equal($('exchange-trading-pair').value,'');assert.equal($('exchange-paper-symbol').readOnly,true);$('exchange-close').click();$('connect-exchange').click();
assert.equal($('exchange-link-account').hidden,true);
const callsBeforeReopen=calls.length;
$('exchange-link-account').dispatchEvent(new Event('click'));
await tick();
assert.equal(calls.length,callsBeforeReopen);
document.querySelector('[data-exchange-kind="dex"]').click();
await change('exchange-provider','uniswap');
await change('exchange-trading-mode','paper');
nativeFails=true;
await change('exchange-trading-pair','a'.repeat(64));
assert.equal($('exchange-scan-status').textContent,'The native app did not confirm a device-authenticated paper session.');
assert.equal($('exchange-paper-form').querySelector('button').disabled,true);
const {PaperAccount,PaperOrderInputError}=await import(new URL('paper-trading.mjs',root));
assert.throws(()=>new PaperAccount().order({symbol:'ETH',side:'buy',quantity:'0',price:'1'}),{name:'Error',message:'Quantity and price must be positive.'});
assert.throws(()=>new PaperAccount().order({symbol:'ETH',side:'sell',quantity:'1',price:'1'}),PaperOrderInputError);
nativeFails=false;
const connection={connectionId:'22222222-2222-4222-8222-222222222222',exchangeId:'kraken',network:catalog.providers.find(row=>row.id==='kraken').networks[0],tradeExpiry:'2h',mode:'live',connected:true,expiresAt:Date.now()+60000,market:'untrusted account text'};
for(const invalid of [[connection,{...connection,exchangeId:'untrusted'}],[connection,connection],[{...connection,network:'untrusted'}]]){
 connections=invalid;
 $('exchange-manage').click();await tick();
 assert.equal($('exchange-linked-connections').children.length,0);
}
connections=[connection];
$('exchange-manage').click();await tick();
const connectionList=$('exchange-linked-connections');
assert.match(connectionList.textContent,/Kraken.*Pair unavailable/);
const [disconnect,revoke]=connectionList.querySelectorAll('button');
const bridge=await import(new URL('native-trading-bridge.mjs?v=key-isolation-20261015',root));
const beforeInvalid=calls.length;
await assert.rejects(bridge.nativeTradingRequest('revoke',{connectionId:'invalid'}));
await assert.rejects(bridge.nativeTradingRequest('disconnect',{connectionId:connection.connectionId,extra:true}));
assert.equal(calls.length,beforeInvalid);
disconnect.click();await tick();
assert.equal(calls.at(-1).method,'disconnect');
assert.match($('exchange-scan-status').textContent,/Refresh connections before trying again/);
assert(disconnect.disabled&&revoke.disabled);
const beforeRetry=calls.length;
revoke.dispatchEvent(new Event('click'));await tick();
assert.equal(calls.length,beforeRetry);
$('exchange-manage').click();await tick();
const detachedControl=connectionList.querySelector('button');
assert.equal(detachedControl.disabled,false);
deferredMethods.add('status');
deferredMethods.add('agent-stoppable-connections');
$('exchange-agent-stop').click();
$('exchange-manage').click();
await tick();
assert(deferredReplies.has('status'));
assert(deferredReplies.has('agent-stoppable-connections'));
w.dispatchEvent(new w.CustomEvent('imortal-account-loaded',{detail:{accountId:'other-public-fixture'}}));
assert.equal($('exchange-dialog').open,false);
assert.equal($('exchange-paper-result').textContent,'');
assert.equal(connectionList.children.length,0);
const beforeDetachedClick=calls.length;
detachedControl.click();await tick();
assert.equal(calls.length,beforeDetachedClick);
$('connect-exchange').click();
deferredReplies.get('status')([connection]);
deferredReplies.get('agent-stoppable-connections')([{
 connectionId:connection.connectionId,exchangeId:connection.exchangeId,network:connection.network,mode:'live'
}]);
await tick();
assert.equal(connectionList.children.length,0);
assert.equal(calls.length,beforeDetachedClick);
assert.equal($('exchange-agent-stop').disabled,false);
// Keep the dashboard timer deterministic and exercise the actual native bridge.
const originalSetInterval=globalThis.setInterval;
let pollDashboard;
globalThis.setInterval=(callback,delay)=>{
 assert.equal(delay,5000);
 pollDashboard=callback;
 return 1;
};
Object.defineProperty(document,'hidden',{value:false,configurable:true});
deferredMethods.add('agent-trade-performance');
try {
 await import(new URL('agent-trade-dashboard.js',root));
 const source='agent-trade-performance';
 const point=principalMinor=>({currency:'USD',observedAt:Date.now(),principalMinor,pnlMinor:'7'});
 const principal=$('agent-trade-principal'), feed=$('agent-trade-feed-status');
 deferredReplies.get(source)(point('100'));await tick();
 assert.equal(feed.textContent,'Live');
 void pollDashboard();
 const stale=deferredReplies.get(source);
 w.dispatchEvent(new w.Event('imortal-account-access-lost'));
 assert.equal(principal.textContent,'—');
 stale(point('9900'));await tick();
 assert.equal(principal.textContent,'—');
 const beforePoll=calls.length;
 await pollDashboard();
 assert.equal(calls.length,beforePoll);
 w.dispatchEvent(new w.Event('imortal-account-loaded'));
 await tick();
 const current=deferredReplies.get(source);
 assert.notEqual(current,stale);
 current(point('200'));await tick();
 assert.equal(feed.textContent,'Live');
 assert.match(principal.textContent,/2[.,]00/);
} finally {
 globalThis.setInterval=originalSetInterval;
 w.dispatchEvent(new w.Event('pagehide'));
 await tick();
}
w.close();console.log('Passed provider-scoped DEX/Hyper discovery, network labels, pagination, native instrument binding and stale-approval isolation.');
