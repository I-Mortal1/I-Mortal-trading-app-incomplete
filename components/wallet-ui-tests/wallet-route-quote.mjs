import assert from 'node:assert/strict';import {JSDOM} from 'jsdom';import {readFile} from 'node:fs/promises';import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';
const root=pathToFileURL(resolve(process.argv[2]??'components/account-authentication-host/wwwroot')+'/');
const {routeQuoteRequest,bindRouteQuote,uniswapQuoteChainIds}=await import(new URL('wallet-route-quote.mjs',root));
const {configuredWalletToken}=await import(new URL('wallet-sell.mjs',root));
const catalog=JSON.parse(await readFile(new URL('exchange-catalog.json',root),'utf8'));
const uniswap=catalog.providers.find(item=>item.id==='uniswap');
const catalogNames={eth:'Ethereum',optimism:'Optimism',bsc:'BNB Chain',unichain:'Unichain',polygon_pos:'Polygon',monad:'Monad','x-layer':'X Layer','world-chain':'World Chain',soneium:'Soneium',tempo:'Tempo',megaeth:'MegaETH',robinhood:'Robinhood Chain',arc:'Arc',base:'Base',arbitrum:'Arbitrum',celo:'Celo',avax:'Avalanche',ink:'Ink',linea:'Linea',elysium:'Elysium',zora:'Zora'};
assert.deepEqual(Object.keys(uniswapQuoteChainIds).sort(),Object.keys(catalogNames).sort());
for(const [network,name] of Object.entries(catalogNames))assert.equal(uniswapQuoteChainIds[network],uniswap.networkChainIds[name],`catalog chain ID ${network}`);
const serviceSource=await readFile(resolve(process.argv[2]??'components/account-authentication-host/wwwroot','../../UniswapQuoteService.cs').replace('wwwroot\\..\\..\\UniswapQuoteService.cs','UniswapQuoteService.cs'),'utf8').catch(async()=>readFile(resolve('components/account-authentication-host/UniswapQuoteService.cs'),'utf8'));
const serviceRoutes=Array.from(serviceSource.matchAll(/\[(\d+)\]="(2\.0|2\.1\.2)"/g),match=>[Number(match[1]),match[2]]);
assert.deepEqual(serviceRoutes.map(([id])=>id).sort((a,b)=>a-b),Object.values(uniswapQuoteChainIds).sort((a,b)=>a-b),'server and UI supported-chain lists must match');
assert.equal(uniswapQuoteChainIds.zksync,undefined,'ZKsync quote stays disabled while only sunset router 2.0 is listed');
assert(!serviceRoutes.some(([id])=>id===324),'server must deny ZKsync until an active router version is documented');
assert(serviceRoutes.every(([,version])=>version==='2.1.2'));
const wallet={network:'base',deviceEnrollmentVerified:true,canTransact:true,address:'0x'+'1'.repeat(40)};
const selection={network:'base',exchangeId:'uniswap',token:configuredWalletToken('ETH','base'),output:configuredWalletToken('USDC','base'),amount:'1.25'};
assert.equal(routeQuoteRequest(selection,wallet).request.amount,'1250000000000000000');
for(const bad of [{...selection,amount:'1e3'},{...selection,amount:'0'},{...selection,exchangeId:'jupiter'},{...selection,output:configuredWalletToken('USDC','eth')},{...selection,token:{...selection.token,decimals:undefined}}])assert.throws(()=>routeQuoteRequest(bad,wallet));
assert.throws(()=>routeQuoteRequest(selection,{...wallet,deviceEnrollmentVerified:false}));
for(const [network,chainId] of Object.entries(uniswapQuoteChainIds)){
 const pair={network,exchangeId:'uniswap',token:{source:'configured',symbol:'IN',network,address:'0x'+'2'.repeat(40),decimals:18},output:{source:'configured',symbol:'OUT',network,address:'0x'+'3'.repeat(40),decimals:6},amount:'1'};
 const scopedWallet={...wallet,network,address:'0x'+'1'.repeat(40)};
 assert.equal(routeQuoteRequest(pair,scopedWallet).request.chainId,chainId,`chain mapping ${network}`);
}
const worldSelection={...selection,network:'world-chain',token:{source:'configured',symbol:'IN',network:'world-chain',address:'0x'+'2'.repeat(40),decimals:18},output:{source:'configured',symbol:'OUT',network:'world-chain',address:'0x'+'3'.repeat(40),decimals:6}};
assert.equal(routeQuoteRequest(worldSelection, {...wallet,network:'world-chain'}).request.chainId,480);
assert.throws(()=>routeQuoteRequest({...selection,network:'boba'}, {...wallet,network:'boba'}),{message:'UNISWAP_NETWORK_NOT_QUALIFIED'});
assert.throws(()=>routeQuoteRequest({...selection,network:'zksync'}, {...wallet,network:'zksync'}),{message:'UNISWAP_ROUTER_VERSION_UNAVAILABLE'});
assert.equal(uniswapQuoteChainIds.elysium,99901,'official API chain omitted from app catalog');
const dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://localhost/wallet.html'}),w=dom.window,q=id=>w.document.getElementById(id);let resolveRequest,calls=0,timer;
w.setTimeout=fn=>{timer=fn;return 1;};w.clearTimeout=()=>{};
try{
 let malformedGas=false,selected=selection;
 bindRouteQuote({doc:w.document,getSelection:()=>selected,request:async(path,body)=>{assert.equal(path,'/auth/web/wallet/quote');calls++;return new Promise(resolve=>{resolveRequest=()=>resolve({...body,amountIn:body.amount,amountOut:'1234567',routing:'CLASSIC',swapGasFeeBaseUnits:malformedGas?'1e3':'42000000000000',permitGasFeeBaseUnits:null,indicativeOnly:true,executionAuthorized:false});});}});
 const load=()=>w.dispatchEvent(new w.CustomEvent('imortal-account-loaded',{detail:wallet}));
 load();q('swap-provider-quote').click();assert(q('swap-provider-quote').disabled);q('swap-dialog').dispatchEvent(new w.Event('input'));resolveRequest();await new Promise(setImmediate);assert(!q('swap-provider-status').textContent.includes('1.234567'));
 q('swap-provider-quote').click();resolveRequest();await new Promise(setImmediate);assert(q('swap-provider-status').textContent.includes('1.234567'));assert(q('swap-provider-status').textContent.includes('CLASSIC'));assert(q('swap-provider-status').textContent.includes('42,000,000,000,000 chain-native base units'));assert(q('swap-provider-status').textContent.includes('Indicative only'));assert.equal(q('buy-amount').value,'1.234567');assert.equal(calls,2);
 timer();assert(q('swap-provider-status').textContent.includes('automatically'));assert.equal(q('buy-amount').value,'—');
 malformedGas=true;q('swap-provider-quote').click();resolveRequest();await new Promise(setImmediate);assert.equal(q('buy-amount').value,'—','malformed gas must clear the indicative output');assert(q('swap-provider-status').textContent.includes('unavailable'));
 w.dispatchEvent(new w.Event('imortal-session-ended'));q('swap-provider-quote').click();assert.equal(calls,3);assert(q('swap-provider-status').textContent.includes('verified wallet'));
 q('swap-dialog').open=true;load();timer();assert.equal(calls,4,'verified selection automatically requests quote without visible estimate button');resolveRequest();await new Promise(setImmediate);
 selected={...selection,network:'zksync'};
 w.dispatchEvent(new w.CustomEvent('imortal-account-loaded',{detail:{...wallet,network:'zksync'}}));
 q('swap-provider-quote').click();
 assert.equal(calls,4,'ZKsync quote gate must deny before requesting a route');
 assert.match(q('swap-provider-status').textContent,/router version is verified for this integration/);
 console.log('Passed route estimate decimals, metadata, account gating, stale response, expiry and logout checks. No signing.');
}finally{w.close();}
