import {getAddress,keccak256} from 'ethers';
import {types} from 'node:util';
import {pinGateway} from './pinned-gateway.mjs';
import {verifiedTradingApprovalKey} from './trading-approval-key.mjs';
import {decodeManualReconciliationOperation as decodeProvider} from './I_Mortal-reconciliation-reply.mjs';
import {snapshotManualPlanData} from './manual-plan-snapshot.mjs';
// Verify an existing deployment against a manifest installed by the trusted
// operator/native provisioning process. This never derives or invents a wallet
// address from an email, a device ID, or an off-device signing key.
function deploymentOptions(value){
 const deny=()=>{throw Error('WALLET_DEPLOYMENT_NOT_CONFIGURED');};
 if(!value||typeof value!=='object'||types.isProxy(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))deny();
 const fields=['caller','manifest','provider','nativeHost','nativeWallet'],keys=Reflect.ownKeys(value),out=Object.create(null);
 if(keys.length!==fields.length)deny();
 for(const key of keys){
  if(typeof key!=='string'||!fields.includes(key))deny();
  const descriptor=Object.getOwnPropertyDescriptor(value,key);
  if(!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))deny();
  out[key]=descriptor.value;
 }
 return Object.freeze(out);
}
export async function verifyEvmWalletDeployment(options){
 let {caller,manifest,provider,nativeHost,nativeWallet}=deploymentOptions(options);
 try{caller=snapshotManualPlanData(caller);manifest=snapshotManualPlanData(manifest);}catch{throw Error('WALLET_DEPLOYMENT_NOT_CONFIGURED');}
 if(!manifest||manifest.accountId!==caller?.accountId||manifest.ownerDeviceId!==caller?.ownerDeviceId||!Number.isSafeInteger(manifest.chainId)||manifest.chainId<=0||typeof manifest.network!=='string'||!manifest.network)throw Error('WALLET_DEPLOYMENT_NOT_CONFIGURED');
 const rpc=pinGateway(provider,['getNetwork','getCode'],'WALLET_DEPLOYMENT_NOT_CONFIGURED'),policy=pinGateway(nativeWallet,['verifyDeploymentPolicy'],'WALLET_DEPLOYMENT_NOT_CONFIGURED'),registry=pinGateway(nativeHost,['verifiedOwner','verifiedTradingApprovalKey'],'INDEPENDENT_APPROVAL_KEY_REQUIRED');
 try{
 if(['wallet','delegationModule','delegatedSigner'].some(name=>typeof manifest[name]!=='string'||manifest[name].length!==42))throw Error('INVALID_WALLET_DEPLOYMENT');
 const wallet=getAddress(manifest.wallet),module=getAddress(manifest.delegationModule),agent=getAddress(manifest.delegatedSigner);
 if([wallet,module,agent].some(value=>/^0x0{40}$/i.test(value))||wallet===module||wallet===agent)throw Error('INVALID_WALLET_DEPLOYMENT');
 const approval=await verifiedTradingApprovalKey(nativeHost,caller);
 if(approval.keyFingerprint!==manifest.approvalKeyFingerprint)throw Error('WALLET_DEVICE_BINDING_MISMATCH');
 let network;try{network=await decodeProvider(rpc.invoke('getNetwork'),'network');}catch{throw Error('WALLET_DEVICE_BINDING_MISMATCH');}
 if(network.chainId!==String(manifest.chainId))throw Error('WALLET_DEVICE_BINDING_MISMATCH');
 for(const [address,expected]of [[wallet,manifest.walletCodeHash],[module,manifest.delegationModuleCodeHash]]){
  if(typeof expected!=='string'||expected.length!==66||!/^0x[\da-f]{64}$/i.test(expected))throw Error('VERIFIED_WALLET_CODE_REQUIRED');
  let code;try{code=await decodeProvider(rpc.invoke('getCode',address),'code');}catch{throw Error('WALLET_DEPLOYMENT_CODE_MISMATCH');}
  if(code==='0x'||keccak256(code).toLowerCase()!==expected.toLowerCase())throw Error('WALLET_DEPLOYMENT_CODE_MISMATCH');
 }
 // This native contract-specific decoder must read/validate owner public key,
 // proxy implementation, modules, guards, fallback handler, delegation limits
 // and revocation state. A matching proxy bytecode alone is never sufficient.
 rpc.current();policy.current();registry.current();
 if(await policy.invoke('verifyDeploymentPolicy',Object.freeze(structuredClone(manifest)),caller)!==true)throw Error('WALLET_DEPLOYMENT_POLICY_UNVERIFIED');
 rpc.current();policy.current();registry.current();
 const latestApproval=await verifiedTradingApprovalKey(nativeHost,caller);
 if(latestApproval.keyFingerprint!==approval.keyFingerprint)throw Error('WALLET_DEVICE_BINDING_MISMATCH');
 rpc.current();policy.current();registry.current();
 return Object.freeze({address:wallet,network:manifest.network,chainId:manifest.chainId,deviceEnrollmentVerified:true,delegatedSigner:agent,approvalKeyFingerprint:approval.keyFingerprint});
 }finally{rpc.current();policy.current();registry.current();}
}
