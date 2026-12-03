import {types} from 'node:util';
import {isExplicitProviderTransport} from './I_Mortal-provider-transport.mjs';
function quoteData(value,names,code){
 const deny=()=>{throw Error(code);};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors);
 if(keys.length!==names.length||keys.some(k=>typeof k!=='string'||!names.includes(k)||!descriptors[k].enumerable||!Object.hasOwn(descriptors[k],'value')))deny();
 return Object.freeze(Object.fromEntries(names.map(k=>[k,descriptors[k].value])));
}
const numericChainId = value => Number.isSafeInteger(value) && value > 0;
// Uniswap's documented mainnet Trading API set plus its three listed testnets.
// This is deliberately narrower than I-Mortal's deployment discovery catalog.
// ZKsync is omitted: the provider lists only Universal Router 2.0 there, while
// its current notice says 2.0 support ended on 2026-10-21. Fail closed until
// Uniswap publishes an active compatible router version for that chain.
const routerVersions = new Map([
 [1,'2.1.2'],[10,'2.1.2'],[56,'2.1.2'],[130,'2.1.2'],[137,'2.1.2'],[143,'2.1.2'],
 [196,'2.1.2'],[480,'2.1.2'],[1868,'2.1.2'],[4217,'2.1.2'],[4326,'2.1.2'],
 [4663,'2.1.2'],[5042,'2.1.2'],[8453,'2.1.2'],[42161,'2.1.2'],[42220,'2.1.2'],
 [43114,'2.1.2'],[57073,'2.1.2'],[59144,'2.1.2'],[99901,'2.1.2'],[7777777,'2.1.2'],
 [1301,'2.1.2'],[84532,'2.1.2'],[11155111,'2.1.2'],
]);
const routings = new Set(['CLASSIC','DUTCH_V2','DUTCH_V3','PRIORITY','WRAP','UNWRAP','BRIDGE']);
export const uniswapRouterVersion = chainId => routerVersions.get(chainId) ?? null;
function quoteChains(value){
 const deny=()=>{throw Error('UNISWAP_CONFIGURATION_REQUIRED');};
 if(types.isProxy(value)||!Array.isArray(value))deny();
 const d=Object.getOwnPropertyDescriptors(value),length=d.length?.value;
 if(!Number.isSafeInteger(length)||length<1||length>64||Reflect.ownKeys(d).length!==length+1)deny();
 const ids=[];
 for(let i=0;i<length;i++){const entry=d[String(i)];if(!entry||!entry.enumerable||!Object.hasOwn(entry,'value')||!numericChainId(entry.value))deny();ids.push(entry.value);}
 return ids;
}
// Backend-only indicative pricing. Provider calldata/permits are never execution authority.
import {readBoundedResponseJson} from './I_Mortal-bounded-response.mjs';
const address=value=>typeof value==='string'&&/^0x[\da-fA-F]{40}$/.test(value);
async function boundedJson(response){
 return readBoundedResponseJson(response,{maximum:1000000,timeoutMs:15000});
}
const uint=value=>typeof value==='string'&&/^[1-9]\d{0,77}$/.test(value)&&BigInt(value)<(1n<<256n);
export class UniswapQuotes {
 #credential;#fetch;#chains;
 constructor(options={}){
  const {getApiKey,chainIds,fetchImpl}=quoteData(options,['getApiKey','chainIds','fetchImpl'],'UNISWAP_CONFIGURATION_REQUIRED');
  if(typeof getApiKey!=='function'||types.isProxy(getApiKey)||!isExplicitProviderTransport(fetchImpl))throw Error('UNISWAP_CONFIGURATION_REQUIRED');
  this.#credential=getApiKey;this.#fetch=fetchImpl;this.#chains=new Set(quoteChains(chainIds));
 }
 async quote(input){
  const {chainId,tokenIn,tokenOut,amount,swapper,slippageBps}=quoteData(input,['chainId','tokenIn','tokenOut','amount','swapper','slippageBps'],'UNISWAP_INTENT_REJECTED');
  const routerVersion=uniswapRouterVersion(chainId);
  if(!numericChainId(chainId)||!routerVersion||!this.#chains.has(chainId)||!address(tokenIn)||!address(tokenOut)||tokenIn.toLowerCase()===tokenOut.toLowerCase()||!address(swapper)||!uint(amount)||!Number.isInteger(slippageBps)||slippageBps<1||slippageBps>100)throw Error('UNISWAP_INTENT_REJECTED');
  let key;try{key=await this.#credential();}catch{throw Error('UNISWAP_CREDENTIAL_UNAVAILABLE');}
  if(typeof key!=='string'||!key||key.length>4096||! /^[\x21-\x7e]+$/.test(key))throw Error('UNISWAP_CREDENTIAL_UNAVAILABLE');
  let response,data;
  try{
   response=await this.#fetch('https://trade-api.gateway.uniswap.org/v1/quote',{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),headers:{'x-api-key':key,'Content-Type':'application/json',Accept:'application/json','x-universal-router-version':routerVersion},body:JSON.stringify({type:'EXACT_INPUT',tokenInChainId:chainId,tokenOutChainId:chainId,tokenIn,tokenOut,amount,swapper,slippageTolerance:slippageBps/100})});
  }catch{throw Error('UNISWAP_PROVIDER_UNAVAILABLE');}
  if(!response.ok)throw Error(response.status===401||response.status===403?'UNISWAP_AUTHENTICATION_FAILED':response.status===429?'UNISWAP_RATE_LIMITED':response.status===404?'UNISWAP_ROUTE_UNAVAILABLE':'UNISWAP_PROVIDER_UNAVAILABLE');
  try{data=await boundedJson(response);}catch{throw Error('UNISWAP_QUOTE_REJECTED');}
  const q=data?.quote;
  // Some indicative replies omit chain metadata. Reject conflicting metadata when supplied.
  for(const [record,fields] of [[data,['chainId','tokenInChainId','tokenOutChainId']],[q,['chainId','tokenInChainId','tokenOutChainId']],[q?.input,['chainId']],[q?.output,['chainId']]]){
   if(record&&fields.some(field=>Object.hasOwn(record,field)&&record[field]!==chainId))throw Error('UNISWAP_QUOTE_REJECTED');
  }
  if(!routings.has(data?.routing)||typeof q?.quoteId!=='string'||! /^[\w-]{1,128}$/.test(q.quoteId)||!address(q.input?.token)||q.input.token.toLowerCase()!==tokenIn.toLowerCase()||q.input?.amount!==amount||!address(q.output?.token)||q.output.token.toLowerCase()!==tokenOut.toLowerCase()||!uint(q.output?.amount))throw Error('UNISWAP_QUOTE_REJECTED');
  const fee=value=>{
   if(value===undefined||value===null)return null;
   if(typeof value!=='string'||!/^(?:0|[1-9]\d{0,77})$/.test(value)||BigInt(value)>=(1n<<256n))throw Error('UNISWAP_QUOTE_REJECTED');
   return value;
  };
  const swapGasFeeBaseUnits=fee(data.swapGasFee),permitGasFeeBaseUnits=fee(data.permitGasFee);
  const result={provider:'uniswap',chainId,tokenIn,tokenOut,amountIn:amount,amountOut:q.output.amount,quoteId:q.quoteId,routing:data.routing,swapGasFeeBaseUnits,permitGasFeeBaseUnits,observedAt:Date.now(),indicativeOnly:true,executionAuthorized:false};
  if([key,Buffer.from(key).toString('hex'),Buffer.from(key).toString('hex').toUpperCase(),Buffer.from(key).toString('base64'),Buffer.from(key).toString('base64url')].some(value=>JSON.stringify(result).includes(value)))throw Error('UNISWAP_QUOTE_REJECTED');
  return Object.freeze(result);
 }
}
