import ccxt from 'ccxt';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
const ids=new Set(['binance','coinbase','bybit','bitget','kraken','lbank','okx','kucoin']);
// Public SDK route for exchanges without a reviewed CLI, and mobile-native API
// ports. No keys, signed requests, demo URLs or caller-selected hosts.
export class PublicCexMarketData {
 constructor({factory=(id,options)=>new ccxt[id](options),clock=Date.now}={}){this.factory=factory;this.clock=clock;}
 async ticker(exchangeId,market){
  requireAcceptedExchangeEgress();
  if(!ids.has(exchangeId)||typeof market!=='string'||!/^[A-Z0-9]{2,15}\/[A-Z0-9]{2,15}$/.test(market))throw Error('INVALID_PUBLIC_MARKET');
  const client=this.factory(exchangeId,{enableRateLimit:true,timeout:15000,options:{defaultType:'spot'}});
  try{
   const markets=await client.loadMarkets(),asset=markets[market];
   if(!asset||asset.spot!==true||asset.active===false)throw Error('UNSUPPORTED_PUBLIC_MARKET');
   const value=await client.fetchTicker(market),price=value.last;
   if(value.symbol!==market||typeof price!=='number'||!Number.isFinite(price)||price<=0)throw Error('UNVERIFIED_PUBLIC_TICKER');
   const now=this.clock();
   if(value.timestamp!=null&&(!Number.isSafeInteger(value.timestamp)||value.timestamp>now+5000||value.timestamp<now-60000))throw Error('STALE_PUBLIC_TICKER');
   return {exchangeId,market,price:String(price),observedAt:now,source:'public-exchange-api',liveOrderSubmitted:false};
  }finally{await client.close();}
 }
}
