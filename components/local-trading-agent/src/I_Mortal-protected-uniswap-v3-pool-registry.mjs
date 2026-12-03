// Pending protected-host selection. Approval and historical chain inspection
// must be independently admitted. Inspector identities cover effective code,
// including resolved implementation code for supported proxies.
import {transactionExplorer} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const error='PROTECTED_UNISWAP_POOL_REGISTRY_REQUIRED';
const deny=()=>{throw Error(error);};
const fields=(value,names)=>value&&Object.keys(value).sort().join(',')===names;
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
const address=value=>exact(value,/^0x[0-9a-f]{40}$/)&&!/^0x0{40}$/.test(value);
const hash=value=>exact(value,/^0x[0-9a-f]{64}$/)&&!/^0x0{64}$/.test(value);
const token=value=>fields(value,'contract,decimals,symbol')&&address(value.contract)&&
 Number.isSafeInteger(value.decimals)&&value.decimals>=0&&value.decimals<=30&&exact(value.symbol,/^[A-Za-z0-9._-]{1,32}$/);
const identity=value=>fields(value,'implementationHash,runtimeHash')&&hash(value.runtimeHash)&&
 (value.implementationHash===null||hash(value.implementationHash));
const identities=value=>fields(value,'factory,pool,router,token0,token1')&&Object.values(value).every(identity);

function matchesScope(value,scope){
 return ['chainId','blockNumber','blockHash','pool','router'].every(key=>value[key]===scope[key]);
}

export class ProtectedUniswapV3PoolRegistry{
 #approval;#chain;

 constructor(approval,chain){
  if(approval===chain)deny();
  this.#approval=pinGateway(approval,['readApprovedPool'],error);
  this.#chain=pinGateway(chain,['inspectV3Pool'],error);
 }

 async readV3Pool(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const scope=Object.freeze(publicReply(input));
   if(!fields(scope,'blockHash,blockNumber,chainId,pool,router')||!hash(scope.blockHash)||
      !Number.isSafeInteger(scope.blockNumber)||scope.blockNumber<0||!address(scope.pool)||!address(scope.router)||
      scope.pool===scope.router||scope.chainId==='solana:mainnet'||
      !transactionExplorer({chainId:scope.chainId,transactionHash:scope.blockHash}))deny();
   const invoke=async(port,method,query)=>publicReply((await operation.wait(()=>port.invoke(method,query))).value);
   const profile=await invoke(this.#approval,'readApprovedPool',scope);
   if(profile===null)return null;
   if(!fields(profile,'blockHash,blockNumber,chainId,codeIdentities,factory,fee,pool,router,token0,token1')||
      !matchesScope(profile,scope)||!address(profile.factory)||!Number.isSafeInteger(profile.fee)||profile.fee<0||profile.fee>=1000000||
      !token(profile.token0)||!token(profile.token1)||profile.token0.contract>=profile.token1.contract||
      new Set([scope.pool,scope.router,profile.factory,profile.token0.contract,profile.token1.contract]).size!==5||
      !identities(profile.codeIdentities))deny();
   const query=Object.freeze({...scope,factory:profile.factory,fee:profile.fee,
    token0:profile.token0.contract,token1:profile.token1.contract});
   const chain=await invoke(this.#chain,'inspectV3Pool',query);
   if(!fields(chain,'blockHash,blockNumber,chainId,codeIdentities,factory,factoryPool,fee,pool,router,token0,token0Decimals,token1,token1Decimals')||
      !matchesScope(chain,scope)||chain.factory!==query.factory||chain.factoryPool!==scope.pool||chain.fee!==query.fee||
      chain.token0!==query.token0||chain.token1!==query.token1||chain.token0Decimals!==profile.token0.decimals||
      chain.token1Decimals!==profile.token1.decimals||!identities(chain.codeIdentities)||
      digest(chain.codeIdentities)!==digest(profile.codeIdentities))deny();
   if(digest(profile)!==digest(await invoke(this.#approval,'readApprovedPool',scope)))deny();
   this.#approval.current();
   this.#chain.current();
   operation.assertCurrent();
   return {...scope,token0:profile.token0,token1:profile.token1};
  }catch{deny();}
  finally{operation.retire();}
 }
}
