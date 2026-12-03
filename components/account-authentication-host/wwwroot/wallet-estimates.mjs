import {canonicalNetwork} from './network-directory.mjs';
const nativeSlugs={ETH:['eth','ethereum'],BTC:['bitcoin','bitcoin'],SOL:['solana','solana']};
export function sameAsset(a,b){
 if(canonicalNetwork(a?.network)!==canonicalNetwork(b?.network))return false;
 if(a.address&&a.address!=='ETH')return a.address.startsWith('0x')?a.address.toLowerCase()===b.address?.toLowerCase():a.address===b.address;
 if(!b.address&&/^[a-f0-9]{64}$/.test(a.detailKey??'')&&a.detailKey===b.detailKey&&a.source===b.source&&a.url===b.url)return true;
 const native=nativeSlugs[a.symbol];return !!native&&native[0]===canonicalNetwork(a.network)&&!b.address&&b.url===`https://coinmarketcap.com/currencies/${native[1]}/`;
}
export function estimateAmount(amount,inputPrice,outputPrice=1){
 if(!/^\d+(?:\.\d+)?$/.test(amount)||amount.length>80)throw Error('Enter a positive amount.');
 const value=Number(amount)*inputPrice/outputPrice;
 if(!(Number(amount)>0&&inputPrice>0&&outputPrice>0&&Number.isFinite(value)&&value>0))throw Error('Market estimate unavailable.');
 return value;
}
export function createPriceReader(fetcher=fetch){
 const cache=new Map();
 const valid=row=>typeof row?.priceUsd==='number'&&Number.isFinite(row.priceUsd)&&row.priceUsd>0&&Number.isFinite(Date.parse(row.observedAt))&&Date.now()-Date.parse(row.observedAt)<=90000&&Date.parse(row.observedAt)<=Date.now()+5000;
 const result=row=>({value:row.priceUsd,source:row.priceSource||row.source,observedAt:row.observedAt});
 return async function price(token){
  if(!token||(token.network==='unknown'&&!token.detailKey))throw Error('Select a token on a verified network.');
  const identity={network:canonicalNetwork(token.network),address:token.address==='ETH'?'':token.address||'',symbol:token.symbol};
  const key=JSON.stringify([identity.network,identity.address.startsWith('0x')?identity.address.toLowerCase():identity.address,identity.address?'':identity.symbol,...(!identity.address&&identity.network==='unknown'?[token.source,token.url,token.detailKey]:[])]);
  const prior=cache.get(key);
  if(valid(token)&&(!prior?.value||Date.parse(token.observedAt)>Date.parse(prior.value.observedAt))){const value=result(token);cache.set(key,{at:Date.now(),value,promise:Promise.resolve(value)});return value;}
  if(prior&&(prior.pending||Date.now()-prior.at<20000))return prior.promise.then(value=>{if(valid({priceUsd:value.value,observedAt:value.observedAt}))return value;if(cache.get(key)===prior)cache.delete(key);return price(token);});
  // A selected listing is already an exact registered asset, not a symbol search.
  if(valid(token)){const value=result(token);cache.set(key,{at:Date.now(),value,promise:Promise.resolve(value)});return value;}
  const entry={at:Date.now(),pending:true,promise:null};
  entry.promise=(async()=>{
   let response;
   try{response=await fetcher('/market/price?'+new URLSearchParams({...identity,...(token.detailKey?{key:token.detailKey}:{})}),{cache:'no-store',signal:AbortSignal.timeout(4500)});}
   catch{throw Error('Price provider is taking too long. Please retry shortly.');}
   if(!response.ok)throw Error(response.status===404?'No fresh provider quote is available for this exact token. Newly launched or untracked tokens may not have a price yet.':'Price provider unavailable. Please retry shortly.');
   const row=await response.json();
   const addressMatch=identity.address.startsWith('0x')?identity.address.toLowerCase()===row.address?.toLowerCase():identity.address===row.address;
   if(row.network!==identity.network||!addressMatch||(!identity.address&&row.symbol!==identity.symbol))throw Error('Market asset mismatch.');
   if(!valid(row))throw Error('Fresh market price unavailable.');return result(row);
  })();
  cache.set(key,entry);entry.promise.then(value=>{entry.value=value;entry.pending=false;entry.at=Date.now();},()=>{if(cache.get(key)===entry)cache.delete(key);});
  return entry.promise;
 };
}
export function createEstimateView(getState,price=createPriceReader()){
 const $=id=>document.getElementById(id);let revision=0,timer;
 const status=document.createElement('p');status.className='muted';status.id='swap-market-estimate';status.setAttribute('role','status');$('buy-amount').closest('.swap-field').append(status);
 const box=document.createElement('div');box.hidden=true;const label=document.createElement('label');label.htmlFor='transaction-estimate';label.textContent='Estimated market value (USD)';const output=document.createElement('input');output.id='transaction-estimate';output.readOnly=true;output.value='—';const note=document.createElement('p');note.className='muted';note.setAttribute('role','status');box.append(label,output,note);$('transaction-amount-field').after(box);
 async function run(id){
  const state=getState(),swap=$('swap-dialog').open,transaction=$('transaction-dialog').open&&['buy','sell'].includes(state.action);box.hidden=!transaction;
  const field=swap?$('buy-amount'):output,notice=swap?status:note;
  if((!swap&&!transaction)||(swap&&field.dataset.routeQuote==='true'))return;
  field.value='—';notice.textContent='';const amount=swap?$('sell-amount').value:$('transaction-amount').value;if(!amount.trim()){for(const token of (swap?[state.pay,state.receive]:[state.asset]))if(token)void price(token).catch(()=>{});return;}
  notice.textContent='Loading market estimate…';
  try{
   const read=async(token,leg)=>{if(!token)throw Error(`Select the ${leg} token to estimate its value.`);try{return await price(token);}catch(error){throw Error(`${token.symbol||leg} (${token.network}): ${error.message}`);}};
   const [input,out]=await Promise.all([read(swap?state.pay:state.asset,swap?'payment':'asset'),swap?read(state.receive,'receive'):Promise.resolve(null)]);
   const value=estimateAmount(amount,input.value,out?.value??1);if(id!==revision||(swap&&field.dataset.routeQuote==='true'))return;
   field.value=value.toLocaleString('en-US',{maximumSignificantDigits:10,useGrouping:false});
   notice.textContent=`Indicative market estimate · listing sources: ${[...new Set([input.source,out?.source].filter(Boolean))].join(' / ')} · checked ${new Date().toLocaleTimeString()}. Excludes fees, spread, slippage and price impact; not an executable quote. Amount is in ${swap?state.receive.symbol:'USD (input is token units)'}.${swap&&[state.pay,state.receive].some(token=>canonicalNetwork(token.network)!==canonicalNetwork(state.network||state.pay.network))?' Selected assets span different networks or differ from the network selector. This is a market-value comparison; no bridge or executable swap is configured.':''}`;
  }catch(error){if(id===revision&&(!swap||field.dataset.routeQuote!=='true')){field.value='—';notice.textContent=error.message;}}
 }
 function refresh(){const id=++revision;clearTimeout(timer);const receive=$('buy-amount');if(receive.dataset.routeQuote!=='true')receive.value='—';output.value='—';timer=setTimeout(()=>void run(id),60);}
 for(const id of ['sell-amount','transaction-amount'])$(id).addEventListener('input',refresh);
 for(const id of ['swap-network','transaction-network','transaction-asset'])$(id).addEventListener('change',refresh);
 for(const id of ['swap-dialog','transaction-dialog'])$(id).addEventListener('close',()=>{revision++;clearTimeout(timer);});
 document.addEventListener('visibilitychange',refresh);
 setInterval(()=>{if(!document.hidden&&($('swap-dialog').open||$('transaction-dialog').open))refresh();},30000);
 return refresh;
}
