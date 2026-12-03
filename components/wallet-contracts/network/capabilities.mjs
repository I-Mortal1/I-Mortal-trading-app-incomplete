// Family routing is metadata, never proof of deployed support. Unknown networks
// remain unknown; a search catalog entry or arbitrary chain ID cannot enable funds.
import {requireAcceptedTreasuryJitSigning} from '../../account-authentication-host/wwwroot/signing-jit-gate.mjs';
const evm={eth:1,ethereum:1,base:8453,arbitrum:42161,optimism:10,polygon_pos:137,polygon:137,bsc:56,bnb:56,avax:43114,avalanche:43114,gnosis:100,celo:42220,fantom:250,cronos:25,linea:59144,scroll:534352,zksync:324,blast:81457,mantle:5000,mode:34443,metis:1088,moonbeam:1284,moonriver:1285,aurora:1313161554,sonic:146,berachain:80094,unichain:130,worldchain:480,ink:57073,xdc:50};
const others={solana:'svm',bitcoin:'bitcoin',litecoin:'utxo-other',dogecoin:'utxo-other',bch:'utxo-other',cardano:'cardano',tron:'tron',ton:'ton',sui:'sui-move',aptos:'aptos-move',near:'near',xrp:'xrpl',stellar:'stellar',polkadot:'substrate',kusama:'substrate',cosmos:'cosmos',osmosis:'cosmos',injective:'cosmos',algorand:'algorand',tezos:'tezos',hedera:'hedera',icp:'icp',kaspa:'kaspa',stacks:'stacks'};
export function describeNetwork(network){
 if(typeof network!=='string'||!/^[a-z0-9_-]{1,100}$/.test(network))throw Error('INVALID_WALLET_NETWORK');
 if(Object.hasOwn(evm,network))return Object.freeze({network,family:'evm',chainId:evm[network],implementation:'device-wallet-v1',requirements:['Cancun opcode compatibility','P256 verifier gas acceptance','Verified wallet/factory/adapter deployment','Attested device ownership and native signing driver'],live:false});
 const family=others[network]??'unclassified',implementation=family==='svm'?'solana-pda-v1':family==='bitcoin'?'bitcoin-2of2-p2wsh-v1':null;
 return Object.freeze({network,family,implementation,requirements:implementation?['Native chain-specific validation','Verified program/policy and device binding','Testnet and hardware acceptance']:['Reviewed chain-specific custody and execution implementation required'],live:false});
}
export function createChainCapabilityGate({verifyInstalledBinding,resolveVerifiedNetworkDescriptor}){
 if(typeof verifyInstalledBinding!=='function')throw Error('TRUSTED_NETWORK_VERIFIER_REQUIRED');
 return async({network,operation,context})=>{
  let profile=describeNetwork(network);
  // Additional EVM/SVM networks need an independently authenticated descriptor
  // from native protected configuration. Browser JSON can never register one.
  if(profile.family==='unclassified'&&!profile.implementation&&typeof resolveVerifiedNetworkDescriptor==='function'){
   const descriptor=await resolveVerifiedNetworkDescriptor(network);
   if(descriptor?.network===network&&descriptor.family==='evm'&&Number.isSafeInteger(descriptor.chainId)&&descriptor.chainId>0)profile=Object.freeze({...profile,family:'evm',chainId:descriptor.chainId,implementation:'device-wallet-v1',requirements:describeNetwork('eth').requirements});
   else if(descriptor?.network===network&&descriptor.family==='svm')profile=Object.freeze({...profile,family:'svm',implementation:'solana-pda-v1',requirements:describeNetwork('solana').requirements});
  }
  if(!['receive','send','swap','delegate'].includes(operation)||!profile.implementation)throw Error('UNSUPPORTED_WALLET_CHAIN');
  // These are deliberately narrower than the EVM permission model.
  if(profile.family==='bitcoin'&&['swap','delegate'].includes(operation))throw Error('BITCOIN_DEVICE_COSIGN_REQUIRED');
  if(profile.family==='svm'&&['delegate','swap'].includes(operation))throw Error('SOLANA_EXACT_ACTION_APPROVAL_REQUIRED');
  // I_Mortal: a successful legacy deployment callback cannot accept the pending
  // per-event threshold/JIT/on-chain policy. Public metadata and independently
  // verified receive-address inspection confer no funds-moving authority.
  if(operation!=='receive')requireAcceptedTreasuryJitSigning();
  // No supplied `connected`, `verified`, hardware flag or public RPC URI is used.
  // The native verifier must inspect the installed manifest, chain, code/program,
  // device registry, network genesis and exact action policy independently.
  if(await verifyInstalledBinding(profile,operation,context)!==true)throw Error('WALLET_NETWORK_NOT_ACTIVATED');
  return Object.freeze({...profile,operation,live:true});
 };
}
