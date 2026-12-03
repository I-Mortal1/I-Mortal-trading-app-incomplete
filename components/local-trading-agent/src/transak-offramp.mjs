import {types} from 'node:util';
import {isIP} from 'node:net';
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
// Backend-only sandbox adapter. No wallet keys, token transfer or live activation.
// https://docs.transak.com/api/public/create-widget-url
const fail=code=>{throw Error(code);};
const header=value=>typeof value==='string'&&value.length>0&&value.length<=8192&&!/[\r\n]/.test(value);
function offrampData(value,allowed,required,code){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))fail(code);
 const d=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(d);
 if(required.some(k=>!Object.hasOwn(d,k))||keys.some(k=>typeof k!=='string'||!allowed.includes(k)||!d[k].enumerable||!Object.hasOwn(d[k],'value')))fail(code);
 return Object.freeze(Object.fromEntries(keys.map(k=>[k,d[k].value])));
}
function offrampAssets(value){
 const code='OFFRAMP_ASSET_CATALOG_REQUIRED';
 if(types.isProxy(value)||!Array.isArray(value))fail(code);
 const d=Object.getOwnPropertyDescriptors(value),length=d.length?.value;
 if(!Number.isSafeInteger(length)||length<1||length>10000||Reflect.ownKeys(d).length!==length+1)fail(code);
 const rows=[];
 for(let i=0;i<length;i++){
  const slot=d[String(i)];if(!slot||!slot.enumerable||!Object.hasOwn(slot,'value'))fail(code);
  const row=offrampData(slot.value,['symbol','network'],['symbol','network'],code);
  if(typeof row.symbol!=='string'||! /^[A-Z0-9]{1,20}$/.test(row.symbol)||typeof row.network!=='string'||! /^[a-z0-9_-]{1,40}$/.test(row.network))fail(code);
  rows.push(row);
 }
 return Object.freeze(rows);
}
export class TransakOfframpSandbox {
 #key;#token;#verify;#fetch;#origin;#assets;
 constructor(options={}){
  const data=offrampData(options,['apiKey','getAccessToken','verifyRequest','origin','assets','fetchImpl','environment'],['apiKey','getAccessToken','verifyRequest','origin','assets','fetchImpl'],'OFFRAMP_CONFIGURATION_REQUIRED');
  const {apiKey,getAccessToken,verifyRequest,origin,assets,fetchImpl}=data,environment=data.environment===undefined?'staging':data.environment;
  if(environment!=='staging')fail('OFFRAMP_PRODUCTION_ENROLLMENT_REQUIRED');
  if(!header(apiKey)||(typeof getAccessToken!=='function'||types.isProxy(getAccessToken))||(typeof verifyRequest!=='function'||types.isProxy(verifyRequest))||(typeof fetchImpl!=='function'||types.isProxy(fetchImpl)))fail('OFFRAMP_CONFIGURATION_REQUIRED');
  if(typeof origin!=='string')fail('OFFRAMP_ORIGIN_REQUIRED');
  let url;try{url=new URL(origin);}catch{fail('OFFRAMP_ORIGIN_REQUIRED');}
  if(url.protocol!=='https:'||url.origin!==origin||url.username||url.password)fail('OFFRAMP_ORIGIN_REQUIRED');
  this.#assets=offrampAssets(assets);
  this.#key=apiKey;this.#token=getAccessToken;this.#verify=verifyRequest;this.#fetch=fetchImpl;this.#origin=origin;
 }
 async createSession(context,input){
  // Context comes from the authenticated backend, including trusted-proxy IP resolution.
  // Never build it from a client-supplied account ID or arbitrary forwarded headers.
  const trustedContext=offrampData(context,['origin','clientIp'],['origin','clientIp'],'OFFRAMP_REQUEST_REJECTED');
  if(trustedContext.origin!==this.#origin||typeof trustedContext.clientIp!=='string'||!isIP(trustedContext.clientIp))fail('OFFRAMP_REQUEST_REJECTED');
  const {symbol,network,amount,fiatCurrency}=offrampData(input,['symbol','network','amount','fiatCurrency'],['symbol','network','amount','fiatCurrency'],'OFFRAMP_INTENT_REJECTED');
  if(!this.#assets.some(a=>a.symbol===symbol&&a.network===network)||typeof fiatCurrency!=='string'||! /^[A-Z]{3}$/.test(fiatCurrency)||typeof amount!=='string'||amount.length>40||! /^(?:0|[1-9]\d*)(?:\.\d{1,18})?$/.test(amount)||!/[1-9]/.test(amount))fail('OFFRAMP_INTENT_REJECTED');
  const intent=Object.freeze({symbol,network,amount,fiatCurrency});
  let approved=false;try{approved=await this.#verify(trustedContext,intent)===true;}catch{}
  if(!approved)fail('OFFRAMP_AUTHORIZATION_REQUIRED');
  let token;try{token=await this.#token();}catch{fail('OFFRAMP_CREDENTIAL_UNAVAILABLE');}
  if(!header(token))fail('OFFRAMP_CREDENTIAL_UNAVAILABLE');
  let response,data;
  try{
   response=await this.#fetch('https://api-gateway-stg.transak.com/api/v2/auth/session',{
    method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),
    headers:{'content-type':'application/json',Accept:'application/json','x-api-key':this.#key,'access-token':token,'x-user-ip':trustedContext.clientIp},
    body:JSON.stringify({widgetParams:{apiKey:this.#key,referrerDomain:this.#origin,productsAvailed:'SELL',cryptoCurrencyCode:symbol,network,cryptoAmount:amount,fiatCurrency,hideExchangeScreen:false,isFeeCalculationHidden:false}})
   });
   if(!response.ok)fail('OFFRAMP_PROVIDER_UNAVAILABLE');
   data=await readBoundedResponseJson(response,{maximum:65536,timeoutMs:15000});
  }catch{fail('OFFRAMP_PROVIDER_UNAVAILABLE');}
  let widget;try{widget=new URL(data?.data?.widgetUrl);}catch{fail('OFFRAMP_SESSION_REJECTED');}
  if(widget.origin!=='https://global-stg.transak.com'||widget.username||widget.password||widget.pathname!=='/'||widget.hash||!widget.searchParams.get('sessionId'))fail('OFFRAMP_SESSION_REJECTED');
  // Session URL is a short-lived bearer credential: return only over authenticated
  // TLS with no-store. Never log/store it or accept widget messages as payout proof.
  return Object.freeze({provider:'transak',environment:'staging',widgetUrl:widget.href,singleUse:true,maxLifetimeSeconds:300,payoutVerified:false,liveEnabled:false});
 }
}
