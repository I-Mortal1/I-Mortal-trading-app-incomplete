import assert from 'node:assert/strict';import {JSDOM} from 'jsdom';import {readFile} from 'node:fs/promises';import {resolve} from 'node:path';import {pathToFileURL,fileURLToPath} from 'node:url';
const root=pathToFileURL(resolve(process.argv[2]??fileURLToPath(new URL('../account-authentication-host/wwwroot/',import.meta.url)))+'/');const {stablecoinSale,cryptoSale,saleTokenSelection,bindWalletSell,configuredWalletToken}=await import(new URL('wallet-sell.mjs',root));let checks=0;
for(const [network,symbol]of [['eth','ETH'],['base','ETH'],['arbitrum','ETH'],['optimism','ETH'],['polygon_pos','POL'],['solana','SOL']]){const input=configuredWalletToken(symbol,network);assert.equal(input.network,network);assert.equal(input.address,'');assert.equal(configuredWalletToken('USDC',network).network,network);const sale=stablecoinSale(input,'1');assert.equal(sale.output.symbol,'USDC');assert.equal(sale.output.network,network);assert(Object.isFrozen(sale));assert.equal(sale.exchangeId,network==='solana'?'jupiter':'uniswap');checks++;}
for(const token of [{symbol:'BTC',network:'bitcoin'}, {symbol:'USDC',network:'base',address:'0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'}]){assert.throws(()=>stablecoinSale(token,'1'));checks++;}
for(const amount of ['0','-1','1e3','NaN']){assert.throws(()=>stablecoinSale({symbol:'ETH',network:'base'},amount));checks++;}
const dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://wallet.example'}),w=dom.window,q=id=>w.document.getElementById(id);let calls=0;
try{bindWalletSell({doc:w.document,getToken:()=>({symbol:'ETH',network:'base'}),getAmount:()=>'2',openSwap:(sale,options={})=>{calls++;assert.equal(sale.amount,'2');if(options.chooseOutput)assert.equal(sale.output,null);else assert.equal(sale.output.address,'0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');}});w.dispatchEvent(new w.CustomEvent('imortal-transaction-open',{detail:{action:'sell'}}));assert.equal(q('sell-methods').hidden,false);q('sell-crypto-continue').click();assert.equal(calls,1);q('sell-other-continue').click();assert.equal(calls,2);q('sell-method').value='fiat';q('sell-method').dispatchEvent(new w.Event('change'));assert.equal(q('sell-crypto-panel').hidden,true);assert.equal(q('sell-cash-panel').hidden,false);assert(q('sell-cash-panel').querySelector('button').disabled);assert.equal(calls,2);w.dispatchEvent(new w.CustomEvent('imortal-transaction-open',{detail:{action:'send'}}));assert(q('sell-methods').hidden);checks++;}finally{w.close();}
console.log(`Passed ${checks} stablecoin sale validation and two-path UI cases. Synthetic only; no swap submitted.`);

const usdcInput=configuredWalletToken('USDC','base'),ethInput=configuredWalletToken('ETH','base');
assert.equal(saleTokenSelection(usdcInput,'2').output,null);
assert.equal(saleTokenSelection(configuredWalletToken('BNB','bsc'),'2').output,null);
assert.throws(()=>saleTokenSelection(configuredWalletToken('BNB','bsc'),'0'));
assert.equal(cryptoSale(usdcInput,'2',ethInput).exchangeId,'uniswap');
assert.throws(()=>cryptoSale(usdcInput,'2',usdcInput));
assert.throws(()=>cryptoSale(usdcInput,'2',configuredWalletToken('ETH','eth')));
console.log('Additional token sales reject same-asset and cross-network intents; USDC can be sold into another token.');
