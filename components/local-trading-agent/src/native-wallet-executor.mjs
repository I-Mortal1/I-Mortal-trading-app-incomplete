import {verify} from 'node:crypto';
import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
import {keccak256} from 'ethers';
import {digest,canonical} from './I_Mortal-public-canonical.mjs';
import {verifiedTradingApprovalKey} from './trading-approval-key.mjs';
import {verifyEvmWalletDeployment} from './evm-wallet-deployment.mjs';
import {normalizeEvmEnvelope,verifyEvmSignedEnvelope} from './I_Mortal-evm-signing-envelope.mjs';
import {TeeManualEvmSignOnly,validManualExecutionSigner,snapshotManualSignerConfiguration} from './manual-tee-signer.mjs';
import {EvmWalletBroadcaster} from './evm-wallet-broadcast.mjs';
import {snapshotManualPlanData} from './manual-plan-snapshot.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {createManualSignedHistoryPublication} from './I_Mortal-manual-signed-history-publication.mjs';
import {snapshotManualExecutorOptions,createManualExecutorClock,snapshotManualReservation,requireManualReservationReadback,captureManualExecutionJournal,validateManualWalletPort,captureManualExecutionProvider} from './I_Mortal-manual-executor-options.mjs';
const same=(a,b)=>['accountId','ownerDeviceId','sessionId','agentId'].every(k=>a?.[k]&&a[k]===b?.[k]);
// Concrete composition for ChatTransactionCoordinator. Chain/contract-specific
// native preparation and policy decoding are mandatory, never permissive defaults.
export function createNativeWalletExecutor(options){
 let {nativeHost,nativeWallet,manifest,provider,journal,signerConfiguration,recordVerifiedTransaction,settlementHistory,signedHistoryAdmission,signedHistoryPublication,reconciliationAuthority,clock}=snapshotManualExecutorOptions(options);
 const settlementPort=settlementHistory===undefined?null:
  pinGateway(settlementHistory,['recordVerifiedSettlement'],'NATIVE_TRANSACTION_EXECUTOR_REQUIRED');
 const recordSettlement=settlementPort===null?recordVerifiedTransaction:
  (receipt,budget)=>settlementPort.invoke('recordVerifiedSettlement',receipt,budget);
 clock=createManualExecutorClock(clock);
 journal=captureManualExecutionJournal(journal);
 const publishSigned=signedHistoryPublication===undefined?null:
  createManualSignedHistoryPublication(signedHistoryPublication,journal);
 const protectedHistory=settlementPort!==null||signedHistoryAdmission!==undefined||publishSigned!==null;
 nativeWallet=validateManualWalletPort(nativeWallet);
 provider=captureManualExecutionProvider(provider);
 signerConfiguration=snapshotManualSignerConfiguration(signerConfiguration);
 let deployment;try{deployment=snapshotManualPlanData(manifest);}catch{throw Error('WALLET_DEPLOYMENT_NOT_CONFIGURED');}
 const entries=new Map(),requests=new Map();
 let reserving=false,reservationRetired=false;
 if(deployment.accountId!==signerConfiguration.accountId||deployment.ownerDeviceId!==signerConfiguration.ownerDeviceId||String(deployment.chainId)!==String(signerConfiguration.chainId)||deployment.delegatedSigner?.toLowerCase()!==signerConfiguration.signerAddress?.toLowerCase())throw Error('DELEGATED_SIGNER_MISMATCH');
 async function verifyDeployment(caller){return verifyEvmWalletDeployment({caller,manifest:deployment,provider,nativeHost,nativeWallet});}
 async function policy(caller,signer,plan){
  if(caller?.accountId!==deployment.accountId||caller?.ownerDeviceId!==deployment.ownerDeviceId||!validManualExecutionSigner(signer)||signer.keyAddress?.toLowerCase()!==deployment.delegatedSigner.toLowerCase()||signer.keyRef!==signerConfiguration.keyRef||signer.keyFingerprint!==signerConfiguration.keyFingerprint)return false;
  try{const verified=await verifyDeployment(caller),transaction=normalizeEvmEnvelope(plan.payload.transaction);
   if(transaction.to!==verified.address||transaction.chainId!==String(verified.chainId)||plan.intent.network!==deployment.intentNetwork)return false;
   return await nativeWallet.verifyExecutionPolicy({manifest:deployment,caller,transaction,intent:plan.intent})===true;
  }catch{return false;}
 }
 const signer=new TeeManualEvmSignOnly({configuration:signerConfiguration,nativeHost,nativeWallet,journal,resolveAuthorization:async input=>{
  const entry=requests.get(input.requestId),challenge=input.authorization?.challenge;
  if(!entry||!same(entry.caller,input.caller)||entry.planDigest!==input.planDigest||digest(entry.plan.payload.transaction)!==input.envelopeDigest||!challenge||challenge.version!==1||challenge.purpose!=='imortal-chat-one-transaction'||challenge.requestId!==input.requestId||challenge.planDigest!==entry.planDigest||!same(challenge,entry.caller)||!Number.isSafeInteger(challenge.expiresAt)||challenge.expiresAt<=clock()||challenge.expiresAt>entry.plan.expiresAt||!Number.isSafeInteger(challenge.issuedAt)||challenge.issuedAt>clock()||clock()-challenge.issuedAt>60000||challenge.expiresAt-challenge.issuedAt>60000)return false;
  const approval=await verifiedTradingApprovalKey(nativeHost,input.caller),proof=Buffer.from(input.authorization.deviceProof??'','base64url');
  if(proof.length!==64||!verify('sha256',Buffer.from(canonical(challenge)),{key:approval.publicKey,dsaEncoding:'ieee-p1363'},proof))return false;
  return policy(entry.caller,entry.plan.signer,entry.plan);
 }});
 const broadcaster=new EvmWalletBroadcaster({provider,journal,manifest:deployment,nativeHost,nativeWallet,signedHistoryAdmission,reconciliationAuthority});
 return Object.freeze({
  async prepare(caller,intent,connectedSigner){
   // I_Mortal block new effects until independent native signing acceptance.
   requireAcceptedTreasuryJitSigning();
   if(nativeHost.liveExecutionEnabled!==true)throw Error('LIVE_EXECUTION_DISABLED');
   await verifyDeployment(caller);
   const result=snapshotManualPlanData(await nativeWallet.prepareExecution({caller,intent,signer:connectedSigner,manifest:deployment}));
   if(!result||result.simulated!==true||result.accountId!==caller.accountId||result.ownerDeviceId!==caller.ownerDeviceId||digest(result.intent)!==digest(intent)||!Number.isSafeInteger(result.expiresAt)||result.expiresAt<=clock()||result.expiresAt>clock()+120000)throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');
   const transaction=normalizeEvmEnvelope(result.payload?.transaction),prepared=snapshotManualPlanData({...result,payload:{...result.payload,transaction}});
   if(!await policy(caller,connectedSigner,prepared)||await nativeWallet.verifyPreparedExecution({caller,intent,prepared,manifest:deployment})!==true)throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');
   const plan={intent:prepared.intent,payload:prepared.payload,summary:prepared.summary,expiresAt:prepared.expiresAt,signer:connectedSigner},planDigest=digest(plan);
   for(const [key,entry]of entries)if(entry.plan.expiresAt<=clock())entries.delete(key);
   if(entries.size>=100)throw Error('CHAT_TRANSACTION_NOT_CONFIGURED');
   entries.set(planDigest,{caller:structuredClone(caller),plan:structuredClone(plan),planDigest});return prepared;
  },
  async verifyPreparedExecution(caller,intent,result){return digest(result.intent)===digest(intent)&&await nativeWallet.verifyPreparedExecution({caller,intent,prepared:result,manifest:deployment})===true;},
  verifyOneShotPolicy:policy,
  async reserve(options){
   // I_Mortal block new effects until independent native signing acceptance.
   requireAcceptedTreasuryJitSigning();
   if(reserving||reservationRetired){reservationRetired=true;throw Error('EXECUTION_RESERVATION_REQUIRED');}
   reserving=true;
   try{
   const {accountId,requestId,planDigest,expiresAt}=snapshotManualReservation(options);
   const entry=entries.get(planDigest);if(!entry||entry.caller.accountId!==accountId||entry.plan.expiresAt<=clock()||expiresAt>entry.plan.expiresAt||expiresAt<=clock()||requests.has(requestId)||requests.size>=100)throw Error('CHAT_APPROVAL_EXPIRED');
   const tx=entry.plan.payload.transaction;
   if(reservationRetired)throw Error('EXECUTION_RESERVATION_REQUIRED');
   journal.reserve({requestId,caller:entry.caller,planDigest,chainId:tx.chainId,signerAddress:deployment.delegatedSigner,nonce:tx.nonce});
   if(reservationRetired)throw Error('EXECUTION_RESERVATION_REQUIRED');
   requireManualReservationReadback(journal.read(entry.caller,requestId),{request_id:requestId,account:entry.caller.accountId,device:entry.caller.ownerDeviceId,session:entry.caller.sessionId,plan_digest:planDigest,state:'reserved',chain:String(tx.chainId),signer:deployment.delegatedSigner.toLowerCase(),nonce:tx.nonce,tx_hash:null});
   if(reservationRetired)throw Error('EXECUTION_RESERVATION_REQUIRED');
   if(entry.plan.expiresAt<=clock()||expiresAt<=clock())throw Error('CHAT_APPROVAL_EXPIRED');
   if(reservationRetired)throw Error('EXECUTION_RESERVATION_REQUIRED');
   requests.set(requestId,entry);
   }finally{reserving=false;}
  },
  async signViaTeeGateway({caller,plan,authorization,authority,ownerPrivateKeyExportAllowed}){
   const entry=requests.get(authorization?.challenge?.requestId);
   if(!entry||!same(caller,entry.caller)||digest(plan)!==entry.planDigest||authority!=='single-transaction'||ownerPrivateKeyExportAllowed!==false)throw Error('CHAT_BIOMETRIC_REQUIRED');
   return signer.sign({purpose:'manual-wallet',action:entry.plan.intent.action,caller,requestId:authorization.challenge.requestId,transaction:entry.plan.payload.transaction,authorization});
  },
  async verifySignedExecution(plan,signed){return verifyEvmSignedEnvelope(plan.payload.transaction,signed?.signedTransaction,deployment.delegatedSigner);},
  async prepareBroadcast({caller,requestId,plan,signed}){
   const entry=requests.get(requestId),row=entry&&journal.read(caller,requestId);
   if(!entry||!same(caller,entry.caller)||digest(plan)!==entry.planDigest||row?.state!=='signed'||row.plan_digest!==entry.planDigest||!row.tx_hash||!verifyEvmSignedEnvelope(entry.plan.payload.transaction,signed?.signedTransaction,deployment.delegatedSigner))throw Error('EXECUTION_RESERVATION_REQUIRED');
   const reference=keccak256(signed.signedTransaction);
   if(row.tx_hash.toLowerCase()!==reference||signed.reference!==reference||entry.plan.expiresAt<=clock()||!await policy(caller,entry.plan.signer,entry.plan)||entry.plan.expiresAt<=clock())throw Error('EXECUTION_RESERVATION_REQUIRED');
   return Object.freeze({state:'signed',reference,broadcast:false});
  },
  ...(protectedHistory?{async publishSignedHistory(caller,requestId,record){
   requireAcceptedTreasuryJitSigning();
   const entry=requests.get(requestId),owner=I_MortalCallerIdentity(snapshotManualPlanData(caller));
   if(publishSigned===null||signedHistoryAdmission===undefined||settlementPort===null||
      !entry||!same(owner,entry.caller)||entry.plan.expiresAt<=clock())throw Error('PROTECTED_MANUAL_SIGNED_HISTORY_REQUIRED');
   await publishSigned(owner,requestId,entry.planDigest,record);
   if(requests.get(requestId)!==entry||entry.plan.expiresAt<=clock())throw Error('CHAT_APPROVAL_EXPIRED');
  }}:{}),
  async submit(plan,signed,submission){
   requireAcceptedTreasuryJitSigning();
   if(protectedHistory&&(publishSigned===null||signedHistoryAdmission===undefined||settlementPort===null))
    throw Error('PROTECTED_MANUAL_SIGNED_HISTORY_REQUIRED');
   const {idempotencyKey}=submission;
   const entry=requests.get(idempotencyKey);if(!entry||digest(plan)!==entry.planDigest)throw Error('CHAT_APPROVAL_EXPIRED');
   return broadcaster.submit({caller:entry.caller,requestId:idempotencyKey,transaction:entry.plan.payload.transaction,signedTransaction:signed.signedTransaction,intent:entry.plan.intent});
  },
  async verifyReceipt(caller,plan,receipt){const entry=requests.get(receipt?.requestId),row=entry&&journal.read(caller,receipt.requestId);return !!entry&&same(caller,entry.caller)&&digest(plan)===entry.planDigest&&row?.state==='pending'&&row.tx_hash===receipt.reference&&receipt.status==='pending';},
  async record(record){const entry=requests.get(record.requestId);if(!entry||record.accountId!==entry.caller.accountId)throw Error('EXECUTION_RESERVATION_REQUIRED');const state=journal.read(entry.caller,record.requestId);if(record.status==='uncertain')return;await recordVerifiedTransaction({caller:entry.caller,intent:entry.plan.intent,reference:state.tx_hash,status:state.state,requestId:record.requestId});requests.delete(record.requestId);entries.delete(entry.planDigest);},
  async reconcile(caller,requestId){
   const who=I_MortalCallerIdentity(snapshotManualPlanData(caller));
   if(who.accountId!==deployment.accountId||who.ownerDeviceId!==deployment.ownerDeviceId)
    throw Error('EXECUTION_RECEIPT_UNAVAILABLE');
   settlementPort?.current();
   const receipt=await broadcaster.reconcileAndRecord({caller:who,requestId},recordSettlement);
   settlementPort?.current();
   requests.delete(requestId);
   return receipt;
  }
 });
}
