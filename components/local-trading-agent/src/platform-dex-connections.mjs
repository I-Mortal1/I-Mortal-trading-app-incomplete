// Native backend client for I-Mortal's centrally configured EVM DEX integrations.
// Port identity/schema checks are not attestation. The injected gateway must use
// the independently approved protected channel and current provider registry.
import {randomUUID} from 'node:crypto';
import {types} from 'node:util';
import {getAddress} from 'ethers';
import catalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};
import {validDelegatedSigner} from './trading-delegation.mjs';
import {validTradingMarket} from './I_Mortal-trading-market-shape.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';

const deny=()=>{throw Error('DELEGATED_EXECUTION_NOT_CONFIGURED');};
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===[...keys].sort().join(',');
const identifier=v=>typeof v==='string'&&/^[-A-Za-z0-9_:.]{1,160}$/.test(v);
const configuration=value=>{
 if(!exact(value,['executionRef','wallet','chainId','tokenIn','tokenOut'])||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value.executionRef??'')||typeof value.chainId!=='string'||!/^[1-9][0-9]{0,77}$/.test(value.chainId)||BigInt(value.chainId)>=2n**256n)deny();
 for(const key of ['wallet','tokenIn','tokenOut'])if(typeof value[key]!=='string'||!/^0x[0-9a-f]{40}$/i.test(value[key]))deny();
 if(getAddress(value.wallet)==='0x0000000000000000000000000000000000000000'||getAddress(value.tokenIn)===getAddress(value.tokenOut))deny();
 return value;
};
const evmChainIds = Object.freeze({
 ...catalog.providers.find(provider=>provider.id==='uniswap').networkChainIds,
 opBNB: 204,
 Fantom: 250,
 Fraxtal: 252,
 Kava: 2222,
 Aurora: 1313161554,
});
function networkChainId(network) {
 const name = network === 'ZKsync Era' ? 'ZKsync' : network;
 const chainId = Object.hasOwn(evmChainIds,name) ? evmChainIds[name] : undefined;
 // The binding protocol uses canonical decimal strings. The quote API uses JSON numbers.
 if(!Number.isSafeInteger(chainId) || chainId <= 0) deny();
 return String(chainId);
}
function immutable(value){const result=structuredClone(value);function freeze(v){if(v&&typeof v==='object'){for(const x of Object.values(v))freeze(x);Object.freeze(v);}}freeze(result);return result;}

function platformDexOptions(value){
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const fields=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(fields);
 if(keys.length!==2||keys.some(key=>typeof key!=='string'||!['gateway','clock'].includes(key)||!fields[key].enumerable||!Object.hasOwn(fields[key],'value')))deny();
 const gateway=fields.gateway.value,clock=fields.clock.value;
 if(!gateway||typeof gateway!=='object'||types.isProxy(gateway)||typeof clock!=='function'||types.isProxy(clock)||types.isGeneratorFunction(clock))deny();
 return Object.freeze({gateway,clock});
}

export class PlatformDexConnections {
 #port;#clock;#last=-1;
 constructor(options){
  const {gateway,clock}=platformDexOptions(options);
  this.#port=pinGateway(gateway,['verifyCurrentChannel','resolvePlatformDexBinding'],'DELEGATED_EXECUTION_NOT_CONFIGURED');this.#clock=clock;
 }
 #now(){const now=this.#clock();if(!Number.isSafeInteger(now)||now<0||now<this.#last||now>Number.MAX_SAFE_INTEGER-60000)deny();this.#last=now;return now;}
 async #request(action,input){
  try{
   input=structuredClone(publicReply(input));
   const {accountId,agentId,ownerDeviceId,sessionId,exchangeId,network,delegatedSigner}=input;
   const profile=catalog.providers.find(p=>p.id===exchangeId);
   if(profile?.category!=='dex'||profile.adapter!=='evm-contract'||!profile.networks.includes(network)||['Solana','Aptos'].includes(network)||![accountId,agentId,ownerDeviceId,sessionId].every(identifier)||!validDelegatedSigner(delegatedSigner))deny();
   const chainId=networkChainId(network);
   const scope={accountId,agentId,ownerDeviceId,sessionId,exchangeId,network,delegatedSigner};
   const binding=action==='binding-current';
   const allowed=[...Object.keys(scope),...(binding?['mode','configuration']:['market','marketRef',...(action==='resolve'?['withdrawalsAllowed','ownerPrivateKeyExportAllowed']:['configuration'])])];
   if(!exact(input,allowed))deny();
   if(binding){if(input.mode!=='live')deny();scope.configuration=configuration(input.configuration);}
   else{
    if(!validTradingMarket(input.market)||!/^[a-f0-9]{64}$/.test(input.marketRef??''))deny();
    scope.market=input.market;scope.marketRef=input.marketRef;
    if(action==='resolve'){if(input.withdrawalsAllowed!==false||input.ownerPrivateKeyExportAllowed!==false)deny();}
    else scope.configuration=configuration(input.configuration);
   }
   if(scope.configuration&&scope.configuration.chainId!==chainId)deny();
   const before=this.#now(),command={protocol:'imortal-platform-dex-binding-v1',requestId:randomUUID(),action,scope,ownerPrivateKeyExportAllowed:false,withdrawalsAllowed:false};
   const expected=digest(command);
   const current=async()=>{this.#now();if(await this.#port.invoke('verifyCurrentChannel',immutable(command))!==true)deny();if(this.#now()-before>=15000)deny();};
   await current();
   const response=structuredClone(publicReply(await this.#port.invoke('resolvePlatformDexBinding',immutable(command))));
   await current();const after=this.#now();
   if(!exact(response,['protocol','commandDigest','configuration','checkedAt','expiresAt'])||response.protocol!=='imortal-platform-dex-binding-result-v1'||response.commandDigest!==expected||!Number.isSafeInteger(response.checkedAt)||!Number.isSafeInteger(response.expiresAt)||response.checkedAt<before||response.checkedAt>after||response.expiresAt<=after||response.expiresAt>response.checkedAt+60000)deny();
   const result=configuration(response.configuration);
   if(result.chainId!==chainId)deny();
   if(scope.configuration&&digest(scope.configuration)!==digest(result))deny();
   return immutable(result);
  }catch{deny();}
 }
 provisionAgentConnection(input){return this.#request('resolve',input);}
 async validateTradingPair(input){await this.#request('pair-current',input);return true;}
 async validateDelegatedBinding(input){await this.#request('binding-current',input);return true;}
}
