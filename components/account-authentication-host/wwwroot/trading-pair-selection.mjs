// Requested markets only. Native setup must verify venue availability and exact
// token deployments before it can approve a live grant. Symbols grant no access.
export function tradingPairChoices(profile,network,mode='live'){
 if(!profile||!profile.networks.includes(network))return [];
 if(profile.category==='dex')return []; // DEX pairs come only from provider discovery.
 const bases=profile.id==='hyperliquid'?['BTC','ETH','SOL']:profile.category==='cex'?['BTC','ETH','SOL']:
  /solana/i.test(network)?['SOL']:['ETH','WETH','WBTC'];
 const quotes=mode==='paper'?['USD']:profile.id==='hyperliquid'?['USDC']:profile.category==='cex'?['USD','USDC','USDT']:['USDC','USDT'];
 return bases.flatMap(base=>quotes.filter(quote=>quote!==base).map(quote=>`${base}/${quote}`));
}
const bounded=(v,n=256)=>typeof v==='string'&&v.length>0&&v.length<=n&&!/[\x00-\x1f\x7f]/.test(v);
export function validateDiscoveredPairs(page,exchangeId,network){
 if(!page||page.exchangeId!==exchangeId||page.network!==network||!Array.isArray(page.items)||page.items.length>200||page.executionAuthorized!==false||!bounded(page.coverage)||!bounded(page.message,2000)||page.nextCursor!==null&&!bounded(page.nextCursor,768))throw Error('Invalid provider market discovery response.');
 const ids=new Set();
 const items=page.items.map(row=>{if(!row||!/^[a-f0-9]{64}$/.test(row.id??'')||!bounded(row.market)||!bounded(row.kind)||!bounded(row.instrument)||!bounded(row.tokenIn)||!bounded(row.tokenOut)||ids.has(row.id))throw Error('Invalid provider instrument identity.');ids.add(row.id);return Object.freeze({...row});});
 return {...page,items};
}
export async function discoverTradingPairs({exchangeId,network,cursor=null,query='',preview=false,fetchImpl=fetch}){
 if(preview){
  const response=await fetchImpl('/dex-market-snapshots.json',{credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(30000)});
  if(!response.ok)throw Error('Public market snapshot unavailable.');
  const snapshot=await response.json(),entry=snapshot.pages?.find(p=>p.exchangeId===exchangeId&&p.network===network&&p.cursor===cursor);
  if(!entry)return {exchangeId,network,items:[],nextCursor:null,coverage:'unavailable',message:'No provider snapshot for this network. Live discovery requires the updated application host and its configured data sources.',executionAuthorized:false};
  if(!/^\/dex-market-pages\/[a-f0-9]{64}\.json$/.test(entry.path??''))throw Error('Invalid public market snapshot path.');
  const data=await fetchImpl(entry.path,{credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(30000)});
  if(!data.ok)throw Error('Public market snapshot page unavailable.');
  const page=validateDiscoveredPairs(await data.json(),exchangeId,network);
  return {...page,message:`Read-only provider snapshot (${page.observedAt}). ${page.message}`};
 }
 const params=new URLSearchParams({exchangeId,network});if(cursor)params.set('cursor',cursor);if(query)params.set('q',query);
 const response=await fetchImpl('/dex/markets?'+params,{credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(90000)});
 if(!response.ok)throw Error('Provider discovery unavailable. No sample trading pairs were substituted.');
 return validateDiscoveredPairs(await response.json(),exchangeId,network);
}
