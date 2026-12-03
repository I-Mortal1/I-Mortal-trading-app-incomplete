// Shared recovery planning, never a signer, chain transaction or accepting verifier.
import {describeNetwork} from './capabilities.mjs';
const ref=v=>{if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('RECOVERY_PUBLIC_REFERENCE_REQUIRED');return v;};
export function describeRecoveryNetwork(network,profile){
 const d=describeNetwork(network);
 if(d.family==='evm'&&profile==='recoverable-device-wallet-v3')return Object.freeze({network,family:d.family,mechanism:'evm-guardian-delay-v3',implemented:true,enabled:false,requirement:'Verified V3 deployment, linked guardian, replacement proofs, current TEE permit and independent finality'});
 const reason=d.family==='bitcoin'?'Existing 2-of-2 wallet has no lost-device recovery branch; a new pre-enrolled recovery policy and migration are required':d.family==='svm'?'Existing Solana PDA program has no recovery instruction; a reviewed recoverable program and enrollment/migration are required':d.family==='evm'?'Existing EVM wallet must have the reviewed V3 recovery policy and guardian enrollment':'A reviewed chain-specific recovery implementation and enrollment are required';
 return Object.freeze({network,family:d.family,mechanism:null,implemented:false,enabled:false,requirement:reason});
}
export function createAccountRecoveryRouter({verifyInventory,verifyEnrollment,verifyOutcome}){
 if(![verifyInventory,verifyEnrollment,verifyOutcome].every(x=>typeof x==='function'))throw Error('PROTECTED_RECOVERY_VERIFIERS_REQUIRED');
 async function inspect(inventory){
  if(!inventory||Object.getPrototypeOf(inventory)!==Object.prototype||Object.keys(inventory).sort().join(',')!==['account_ref','inventory_ref','wallets'].sort().join(','))throw Error('EXACT_RECOVERY_INVENTORY_REQUIRED');
  ref(inventory.account_ref);ref(inventory.inventory_ref);
  if(!Array.isArray(inventory.wallets)||!inventory.wallets.length||inventory.wallets.length>512)throw Error('BOUNDED_RECOVERY_INVENTORY_REQUIRED');
  const copy=structuredClone(inventory),seen=new Set();
  for(const wallet of copy.wallets){
   if(!wallet||Object.keys(wallet).sort().join(',')!==['network','profile','wallet_ref'].sort().join(','))throw Error('EXACT_RECOVERY_WALLET_REQUIRED');
   ref(wallet.wallet_ref);describeNetwork(wallet.network);
   if(typeof wallet.profile!=='string'||!/^[a-z0-9-]{1,80}$/.test(wallet.profile))throw Error('EXACT_RECOVERY_PROFILE_REQUIRED');
   const key=wallet.network+':'+wallet.wallet_ref;if(seen.has(key))throw Error('DUPLICATE_RECOVERY_WALLET');seen.add(key);
  }
  if(await verifyInventory(structuredClone(copy))!==true)throw Error('VERIFIED_COMPLETE_HOLDINGS_INVENTORY_REQUIRED');
  const routes=[];
  for(const wallet of copy.wallets){const route=describeRecoveryNetwork(wallet.network,wallet.profile);const enrolled=route.implemented&&await verifyEnrollment(structuredClone(copy),structuredClone(wallet),route)===true;routes.push(Object.freeze({...route,wallet_ref:wallet.wallet_ref,status:!route.implemented?'unsupported':enrolled?'enrolled':'not-enrolled'}));}
  return Object.freeze({account_ref:copy.account_ref,inventory_ref:copy.inventory_ref,routes:Object.freeze(routes)});
 }
 return Object.freeze({inspect,async requireCompleteRecovery(inventory){
  const result=await inspect(inventory);
  if(result.routes.some(r=>r.status!=='enrolled'))throw Error('ALL_HELD_NETWORKS_REQUIRE_ENROLLED_RECOVERY');
  for(const route of result.routes)if(await verifyOutcome(structuredClone(result),route)!==true)throw Error('ALL_NETWORK_RECOVERY_FINALITY_REQUIRED');
  return Object.freeze({account_ref:result.account_ref,inventory_ref:result.inventory_ref,all_networks_recovered:true});
 }});
}
