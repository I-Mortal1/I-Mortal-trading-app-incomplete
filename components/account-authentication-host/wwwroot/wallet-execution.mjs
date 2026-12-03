import {validateChatTransaction} from './bankr-chat-intents.mjs';
import {canonicalNetwork} from './network-directory.mjs';
// EVM networks in the bundled Uniswap catalog. This only permits construction
// of a scoped intent; the native execution policy must independently validate
// the chain, asset, wallet and protected signing route before any effect.
export const uniswapEvmWalletNetworks=Object.freeze([
 'arbitrum','arc','avax','bsc','base','boba','celo','eth','elysium','filecoin','gnosis','hyperevm',
 'ink','lens','linea','mantle','megaeth','monad','moonbeam','optimism','polygon_pos','robinhood',
 'scroll','sei','soneium','sonic','taiko','tempo','unichain','world-chain','x-layer','zksync','zora'
]);
const networkNames={
 eth:'Ethereum',base:'Base',arbitrum:'Arbitrum',optimism:'Optimism',polygon_pos:'Polygon',bsc:'BNB Chain',solana:'Solana',
 unichain:'Unichain',monad:'Monad','x-layer':'X Layer',zksync:'ZKsync','world-chain':'World Chain',worldchain:'World Chain',
 soneium:'Soneium',tempo:'Tempo',megaeth:'MegaETH',robinhood:'Robinhood Chain',robinhood_chain:'Robinhood Chain',arc:'Arc',
 celo:'Celo',avax:'Avalanche',gnosis:'Gnosis',ink:'Ink',linea:'Linea',elysium:'Elysium',zora:'Zora',
 boba:'Boba',filecoin:'Filecoin',hyperevm:'HyperEVM',lens:'Lens',mantle:'Mantle',moonbeam:'Moonbeam',
 scroll:'Scroll',sei:'Sei',sonic:'Sonic',taiko:'Taiko'
};
export function walletIntent({action,network,token,output,amount,recipient,exchangeId}){
 const id=canonicalNetwork(network),name=networkNames[id];
 if(!name)throw Error('This network does not have a configured transaction format.');
 const asset=item=>{
  if(!item||canonicalNetwork(item.network)!==id)throw Error('Choose a token deployed on the selected network.');
  if(item.address)return item.address;
  const native={eth:'ETH',base:'ETH',arbitrum:'ETH',optimism:'ETH',polygon_pos:'POL',bsc:'BNB',solana:'SOL'}[id];
  if(item.symbol!==native)throw Error('The selected token needs its verified contract address.');
  return 'native';
 };
 return validateChatTransaction({action,network:name,asset:asset(token),amount,...(action==='send'?{recipient}:action==='sell'?{exchangeId}:{outputAsset:asset(output),exchangeId})});
}
// The browser requests preparation only. Trusted native code independently
// authenticates, simulates, approves, signs and records the exact transaction.
export function createWalletExecution({request,now=Date.now}){
 let prepared=null,revision=0,busy=false,uncertain=false,lastTime=-1;
 function currentTime(){const time=now();if(!Number.isSafeInteger(time)||time<0||time<lastTime){prepared=null;throw Error('Transaction review time is invalid. Prepare a new review.');}lastTime=time;return time;}
 return {
  invalidate(){revision++;prepared=null;},
  get uncertain(){return uncertain;},
  async prepare(intent){
   if(busy)throw Error('A transaction request is already in progress.');
   if(uncertain)throw Error('The previous outcome is uncertain. Reconcile transaction history before trying again.');
   currentTime();busy=true;prepared=null;const current=++revision;
   try{
    const result=await request('chat-transaction-prepare',{intent});
    if(current!==revision)throw Error('Transaction changed. Prepare a new review.');
    const time=currentTime();
    if(!result||typeof result.requestId!=='string'||!result.requestId||result.requestId.length>160||typeof result.summary!=='string'||!result.summary||result.summary.length>4000||result.submitted!==false||result.requiresFreshBiometric!==true||!Number.isSafeInteger(result.expiresAt)||result.expiresAt<=time||result.expiresAt>time+120000)throw Error('No valid native transaction review was returned.');
    prepared={...result};return {...prepared};
   }finally{busy=false;}
  },
  async execute(){
   if(busy)throw Error('A transaction request is already in progress.');
   if(!prepared||prepared.expiresAt<=currentTime()){prepared=null;throw Error('Transaction review expired. Prepare a new review.');}
   const plan=prepared,current=revision;prepared=null;busy=true;
   // Once execution is requested, a transport failure may follow a broadcast.
   // Never automatically retry; reconciliation is needed before another write.
   uncertain=true;
   try{
    const result=await request('chat-transaction-execute',{requestId:plan.requestId});
    if(current!==revision)throw Error('Account or transaction changed. Check transaction history before continuing.');
    if(result?.submitted!==true||!['pending','confirmed'].includes(result.status)||typeof result.reference!=='string'||!result.reference||result.reference.length>256||/[\x00-\x1f\x7f]/.test(result.reference))throw Error('Transaction outcome is uncertain. Check history before trying again.');
    uncertain=false;return result;
   }finally{busy=false;}
  }
 };
}
export function verifiedReceiveAddress(wallet,network){
 if(wallet?.deviceEnrollmentVerified!==true||typeof wallet.network!=='string'||canonicalNetwork(wallet.network)!==canonicalNetwork(network)||typeof wallet.address!=='string')return null;
 // Older wallet records use canTransact. An explicit receive decision takes precedence.
 const canReceive=Object.hasOwn(wallet,'canReceive')?wallet.canReceive===true:wallet.canTransact===true;
 if(!canReceive)return null;
 const id=canonicalNetwork(network);
 if(uniswapEvmWalletNetworks.includes(id)&&/^0x[\da-fA-F]{40}$/.test(wallet.address)&&!/^0x0{40}$/i.test(wallet.address))return wallet.address;
 // Other address formats require their own provisioned network validator.
 return null;
}
