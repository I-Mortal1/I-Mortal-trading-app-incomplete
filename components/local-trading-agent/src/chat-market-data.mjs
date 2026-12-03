import {requireProviderTransport} from './I_Mortal-provider-transport.mjs';
// Public I-Mortal market feed only. No cookies, account tokens or arbitrary URLs.
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
export function createChatMarketReader({origin,fetchImpl}){
 const base=new URL(origin);if(base.protocol!=='https:'||base.origin!==origin||base.username||base.password)throw Error('BANKR_CONFIGURATION_REQUIRED');
 const json=async path=>{requireProviderTransport(fetchImpl);try{const response=await fetchImpl(origin+path,{credentials:'omit',redirect:'error',signal:AbortSignal.timeout(15000)});if(!response.ok)throw Error();return await readBoundedResponseJson(response,{maximum:1000000,timeoutMs:15000});}catch{throw Error('CHAT_DATA_UNAVAILABLE');}};
 return async(name,args)=>{
  if(name==='market_search'){
   if(typeof args.query!=='string'||args.query.length>160||args.network!==undefined&&!/^[a-zA-Z0-9_-]{1,100}$/.test(args.network))throw Error('CHAT_PLAN_INVALID');
   const data=await json('/market/feed?source=all&page=1&network='+encodeURIComponent(args.network??'all')+'&q='+encodeURIComponent(args.query));
   return {available:true,observedAt:data.observedAt,source:'I-Mortal public market providers',sources:data.sources,listings:(data.tokens??[]).slice(0,12).map(t=>({name:t.name,symbol:t.symbol,network:t.network,address:t.address,contractStatus:t.contractStatus,priceUsd:t.priceUsd,change24h:t.change24h,detailKey:t.detailKey})),coverage:'First matching page only; listings are not trading authorization.'};
  }
  if(name==='market_history'){
   if(!/^[a-f0-9]{64}$/.test(args.key)||!['1h','1d','1w','1m','1y','all'].includes(args.range))throw Error('CHAT_PLAN_INVALID');
   const data=await json('/market/coins/'+args.key+'?range='+args.range),prices=(data.prices??[]).filter(p=>Number.isFinite(p.price)&&p.price>0&&Number.isSafeInteger(p.at)).sort((a,b)=>a.at-b.at).filter((p,i,all)=>i===0||p.at!==all[i-1].at);
   const returns=[];for(let i=1;i<prices.length;i++)if(prices[i].at>prices[i-1].at)returns.push(Math.log(prices[i].price/prices[i-1].price));
   const mean=returns.reduce((a,b)=>a+b,0)/(returns.length||1),variance=returns.length>1?returns.reduce((a,b)=>a+(b-mean)**2,0)/(returns.length-1):null;
   return {available:prices.length>0,source:data.chartSource,observedAt:data.observedAt,priceUsd:data.priceUsd,marketCapUsd:data.marketCapUsd,volume24hUsd:data.volume24hUsd,range:args.range,observations:prices.length,sampleReturnVolatilityPct:variance===null?null:Math.sqrt(variance)*100,volatilityDefinition:'Sample standard deviation of log returns between provider observations; not annualized. Observation spacing may vary.',first:prices[0]??null,last:prices.at(-1)??null,notes:data.notes};
  }
  throw Error('CHAT_PLAN_INVALID');
 };
}
