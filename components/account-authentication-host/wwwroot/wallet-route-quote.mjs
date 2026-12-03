import {canonicalNetwork} from './network-directory.mjs';
import {verifiedReceiveAddress} from './wallet-execution.mjs';
// Mainnet chains currently listed by Uniswap's Trading API documentation.
// This is intentionally narrower than the broader deployment-discovery list:
// a discovered router is not proof that the hosted quote API supports a chain.
const chains=Object.freeze({
 eth:1,optimism:10,bsc:56,unichain:130,polygon_pos:137,monad:143,'x-layer':196,
 'world-chain':480,soneium:1868,tempo:4217,megaeth:4326,robinhood:4663,
 arc:5042,base:8453,arbitrum:42161,celo:42220,avax:43114,ink:57073,linea:59144,
 elysium:99901,zora:7777777
});
const nativeAddress='0x0000000000000000000000000000000000000000';
const nativeSymbols=Object.freeze({eth:'ETH',optimism:'ETH',base:'ETH',arbitrum:'ETH',bsc:'BNB',polygon_pos:'POL'});
// These 18-decimal currencies are qualified for fee display only.
const gasDisplaySymbols=Object.freeze({
 ...nativeSymbols,avax:'AVAX',linea:'ETH',monad:'MON',unichain:'ETH',
 'world-chain':'ETH',soneium:'ETH',ink:'ETH',zora:'ETH',robinhood:'ETH','x-layer':'OKB',arc:'USDC',elysium:'HYPE',
});
export const uniswapQuoteChainIds=chains;
export function routeQuoteRequest(selection,wallet){
 const network=canonicalNetwork(selection.network),chainId=Object.hasOwn(chains,network)?chains[network]:null;
 if(selection.exchangeId!=='uniswap')throw Error('VERIFIED_UNISWAP_WALLET_REQUIRED');
 if(network==='zksync')throw Error('UNISWAP_ROUTER_VERSION_UNAVAILABLE');
 if(chainId===null)throw Error('UNISWAP_NETWORK_NOT_QUALIFIED');
 const swapper=verifiedReceiveAddress(wallet,network);
 if(!swapper)throw Error('VERIFIED_UNISWAP_WALLET_REQUIRED');
 const asset=token=>{
  if(!token||canonicalNetwork(token.network)!==network||!Number.isInteger(token.decimals)||token.decimals<0||token.decimals>36||!(token.source==='configured'||token.source==='circle'||token.contractStatus==='confirmed'))throw Error('VERIFIED_TOKEN_METADATA_REQUIRED');
  if(token.address==null||token.address===''||token.address===nativeAddress){
   if(!Object.hasOwn(nativeSymbols,network)||token.symbol!==nativeSymbols[network]||token.decimals!==18)
    throw Error('VERIFIED_TOKEN_METADATA_REQUIRED');
   return {address:nativeAddress,decimals:18};
  }
  if(typeof token.address!=='string'||!/^0x[\da-fA-F]{40}$/.test(token.address))
   throw Error('VERIFIED_TOKEN_METADATA_REQUIRED');
  return {address:token.address,decimals:token.decimals};
 };
 const input=asset(selection.token),output=asset(selection.output),amount=selection.amount;
 if(input.address.toLowerCase()===output.address.toLowerCase()||typeof amount!=='string'||amount.length>80||!/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(amount))throw Error('INVALID_QUOTE_AMOUNT');
 const [whole,fraction='']=amount.split('.');if(fraction.length>input.decimals)throw Error('INVALID_QUOTE_AMOUNT');
 const units=BigInt(whole+fraction.padEnd(input.decimals,'0'));
 if(units<=0n||units>=(1n<<256n))throw Error('INVALID_QUOTE_AMOUNT');
 return Object.freeze({request:Object.freeze({chainId,tokenIn:input.address,tokenOut:output.address,amount:String(units),swapper,slippageBps:50}),outputDecimals:output.decimals});
}
export function bindRouteQuote({doc=document,getSelection,request,preview=false}){
 const win=doc.defaultView,dialog=doc.getElementById('swap-dialog'),button=doc.getElementById('swap-provider-quote'),status=doc.getElementById('swap-provider-status');
 const receive=doc.getElementById('buy-amount');
 let wallet=null,revision=0,active=null,timer=null,debounce=null;
 const clearAmount=()=>{if(receive.dataset.routeQuote==='true'){delete receive.dataset.routeQuote;receive.value='—';}};
 const schedule=()=>{
  if(!wallet||preview)return;
  const current=revision;
  debounce=win.setTimeout(()=>{
   if(current!==revision)return;
   debounce=null;if(dialog.open&&wallet)button.click();
  },400);
 };
 const retire=()=>{
  revision++;
  if(timer!==null)win.clearTimeout(timer);
  if(debounce!==null)win.clearTimeout(debounce);
  timer=null;debounce=null;
  const request=active;active=null;request?.abort();
  button.disabled=false;clearAmount();
 };
 const clear=()=>{
  retire();
  status.textContent='Estimate updates automatically for a verified wallet, supported pair and amount. This does not authorize a swap.';
  schedule();
 };
 for(const event of ['input','change','close'])dialog.addEventListener(event,clear);
 for(const id of ['reverse-tokens','swap-focus','sell-crypto-continue','sell-other-continue'])doc.getElementById(id)?.addEventListener('click',clear);
 for(const event of ['imortal-token-picked','imortal-market-token-action'])win.addEventListener(event,clear);
 win.addEventListener('imortal-account-loaded',event=>{wallet=event.detail?structuredClone(event.detail):null;clear();});
 for(const event of ['imortal-account-access-lost','imortal-session-ended','pagehide'])win.addEventListener(event,()=>{wallet=null;clear();});
 button.addEventListener('click',async()=>{
  if(active)return;retire();const current=revision;
  if(preview){status.textContent='Live route estimates are unavailable in the demo.';return;}
  let prepared;try{prepared=routeQuoteRequest(getSelection(),wallet);}catch(error){
   status.textContent=error.message==='UNISWAP_ROUTER_VERSION_UNAVAILABLE'
    ?'I_Mortal route estimates are unavailable for ZKsync until its published Uniswap router version is verified for this integration.'
    :error.message==='UNISWAP_NETWORK_NOT_QUALIFIED'
    ?'Protected Uniswap route estimates are unavailable on the selected network.'
    :'A verified wallet and confirmed same-network token decimals are required for a Uniswap route estimate.';
   return;
  }
  const gasSymbol=gasDisplaySymbols[canonicalNetwork(wallet.network)];
  const controller=new AbortController();
  active=controller;button.disabled=true;status.textContent='Requesting Uniswap route estimate…';
  try{
   const result=await request('/auth/web/wallet/quote',prepared.request,{signal:controller.signal});
   if(current!==revision)return;
   const r=prepared.request;
   if(!result||result.indicativeOnly!==true||result.executionAuthorized!==false||result.chainId!==r.chainId||result.tokenIn?.toLowerCase()!==r.tokenIn.toLowerCase()||result.tokenOut?.toLowerCase()!==r.tokenOut.toLowerCase()||result.amountIn!==r.amount||typeof result.amountOut!=='string'||!/^[1-9]\d{0,77}$/.test(result.amountOut)||BigInt(result.amountOut)>=(1n<<256n)||typeof result.routing!=='string'||!['CLASSIC','DUTCH_V2','DUTCH_V3','PRIORITY','WRAP','UNWRAP','BRIDGE'].includes(result.routing))throw Error('INVALID_QUOTE');
   const gasFees=[];
   for(const [label,value] of [['swap gas',result.swapGasFeeBaseUnits],['permit gas',result.permitGasFeeBaseUnits]]){
    if(value===null||value===undefined)continue;
    if(typeof value!=='string'||!/^\d{1,78}$/.test(value)||BigInt(value)>=(1n<<256n))throw Error('INVALID_QUOTE');
    const grouped=value.replace(/\B(?=(\d{3})+(?!\d))/g,',');
    const baseUnits=`${grouped} chain-native base units`;
    let estimate=`${grouped} base units (fee currency unverified)`;
    if(gasSymbol){
     const digits=BigInt(value).toString().padStart(19,'0');
     const fraction=digits.slice(-18).replace(/0+$/,'');
     const nativeAmount=digits.slice(0,-18)+(fraction?'.'+fraction:'');
     estimate=`${nativeAmount} ${gasSymbol} (${baseUnits})`;
    }
    gasFees.push(`Estimated ${label}: ${estimate}`);
   }
   const digits=result.amountOut.padStart(prepared.outputDecimals+1,'0'),split=digits.length-prepared.outputDecimals;
   const amount=prepared.outputDecimals?digits.slice(0,split)+'.'+digits.slice(split):digits;
   receive.dataset.routeQuote='true';receive.value=amount;
   const marketNotice=doc.getElementById('swap-market-estimate');
   if(marketNotice)marketNotice.textContent='';
   const feeText=gasFees.length?gasFees.join(' · '):'Native gas estimate unavailable for this route.';
   status.textContent=`Uniswap ${result.routing} route estimate: ${amount}. ${feeText} Indicative only; simulation and device approval are checked separately. Refresh after 15 seconds.`;
   timer=win.setTimeout(()=>{if(current===revision)clear();},15000);
  }catch{if(current===revision){clearAmount();status.textContent='Uniswap route estimate unavailable. No transaction was sent.';}}
  finally{if(active===controller){active=null;button.disabled=false;}}
 });
}
