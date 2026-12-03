import {createHash} from 'node:crypto';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {readFile,lstat,realpath,mkdtemp,rm} from 'node:fs/promises';
import {isAbsolute,join} from 'node:path';
import {tmpdir} from 'node:os';
import pins from '../../exchange-cli-tools/tool-pins.json' with {type:'json'};
const validPair=value=>typeof value==='string'&&/^[A-Z0-9]{2,15}\/(?:USD|USDT|USDC|EUR|GBP|BTC|ETH)$/.test(value);
export function publicTickerArguments(exchangeId,market){
 if(!validPair(market))throw Error('INVALID_PUBLIC_MARKET');
 const symbol=market.replace('/',''),product=market.replace('/','-');
 switch(exchangeId){
  case 'binance':return ['spot','ticker-price','--symbol',symbol];
  case 'coinbase':return ['products','ticker',product];
  case 'bitget':return ['--read-only','market','--action','tickers','--category','SPOT','--symbol',symbol];
  case 'okx':return ['market','ticker',product,'--json'];
  default:throw Error('OFFICIAL_CLI_NOT_CONFIGURED');
 }
}
export function normalizePublicTicker(exchangeId,market,value){
 let price,symbol;
 if(exchangeId==='binance'){price=value.price;symbol=value.symbol;}
 if(exchangeId==='okx'){const rows=Array.isArray(value)?value:(value.code==='0'?value.data:null);if(rows?.length===1){price=rows[0].last;symbol=rows[0].instId;}}
 // SDK and CLI envelopes are version-specific; accept only this reviewed shape.
 if(exchangeId==='bitget'&&(value.code==='00000'||value.endpoint==='GET /api/v3/market/tickers'&&typeof value.requestTime==='string')&&value.data?.length===1){price=value.data[0].lastPrice;symbol=value.data[0].symbol;}
 if(exchangeId==='coinbase'){price=value.price;symbol=value.product_id;}
 const expected=['okx','coinbase'].includes(exchangeId)?market.replace('/','-'):market.replace('/','');
 if(symbol!==expected||typeof price!=='string'||!/^\d{1,15}(?:\.\d{1,18})?$/.test(price)||Number(price)<=0||!Number.isFinite(Number(price)))throw Error('UNVERIFIED_PUBLIC_TICKER');
 return {exchangeId,market,price};
}
// Typed public-data-only wrapper. Live orders stay behind TradingConnectionService,
// signed grants, encrypted credentials and provider permission introspection.
export function requireOfficialCliSessionIdentity(caller) {
 const identity = [caller?.accountId, caller?.ownerDeviceId, caller?.sessionId];
 if (caller?.deviceAuthenticated !== true ||
     identity.some(value => typeof value !== 'string' || value.length < 1 || value.length > 256))
  throw Error('VERIFIED_NATIVE_SESSION_REQUIRED');
 return JSON.stringify(identity);
}

export class OfficialCliMarketData {
 constructor({toolsRoot,authorizeSession,run,clock=Date.now}){
  if(!isAbsolute(toolsRoot??'')||typeof authorizeSession!=='function')throw Error('NATIVE_CLI_CONFIGURATION_REQUIRED');
  this.root=toolsRoot;this.authorize=authorizeSession;this.run=run;this.clock=clock;
 }
 async ticker(session,exchangeId,market){
  requireAcceptedExchangeEgress();
  const args=publicTickerArguments(exchangeId,market),pin=pins[exchangeId],caller=await this.authorize(session);
  const identity=requireOfficialCliSessionIdentity(caller);
  // No ambient subprocess fallback. Production requires an independently isolated executor.
  if(typeof this.run!=='function')throw Error('ISOLATED_CLI_EXECUTOR_REQUIRED');
  const entry=join(this.root,pin.entry),info=await lstat(entry);
  if(!info.isFile()||info.isSymbolicLink()||await realpath(entry)!==entry||createHash('sha256').update(await readFile(entry)).digest('hex')!==pin.sha256)throw Error('UNVERIFIED_OFFICIAL_CLI');
  const directory=await mkdtemp(join(tmpdir(),'imortal-public-cli-'));
  try{
   const fresh=await this.authorize(session);
   if(requireOfficialCliSessionIdentity(fresh)!==identity)throw Error('VERIFIED_NATIVE_SESSION_REQUIRED');
   const env={PATH:'/usr/bin:/bin',HOME:directory,XDG_CONFIG_HOME:directory,XDG_DATA_HOME:directory,XDG_CACHE_HOME:directory,LANG:'C.UTF-8',NO_COLOR:'1'};
   // This wrapper runs on macOS/Linux or inside WSL. No API credentials, keyring
   // socket, dynamic endpoint, loader/preload, proxy or user profile is inherited.
   let output;try{output=await this.run(process.execPath,[entry,...args],{cwd:directory,env,shell:false,timeout:20000,maxBuffer:1024*1024});}catch{throw Error('OFFICIAL_CLI_PUBLIC_DATA_UNAVAILABLE');}
   const completed=await this.authorize(session);
   if(requireOfficialCliSessionIdentity(completed)!==identity)throw Error('VERIFIED_NATIVE_SESSION_REQUIRED');
   let value;try{value=JSON.parse(output.stdout);}catch{throw Error('UNVERIFIED_PUBLIC_TICKER');}
   if(!value||typeof value!=='object'||Array.isArray(value)&&exchangeId!=='okx')throw Error('UNVERIFIED_PUBLIC_TICKER');
   return {...normalizePublicTicker(exchangeId,market,value),observedAt:this.clock(),source:'official-cli',liveOrderSubmitted:false};
  }finally{await rm(directory,{recursive:true,force:true});}
 }
}
