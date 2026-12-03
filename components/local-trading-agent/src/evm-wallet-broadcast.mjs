import {keccak256,getAddress} from 'ethers';
import {types} from 'node:util';
import {requireAcceptedTreasuryJitSigning} from './treasury-jit-signing.mjs';
import {decodeManualReconciliationOperation as decodeReconciliation,snapshotManualReconciliationJournal,snapshotManualSignedJournal} from './I_Mortal-reconciliation-reply.mjs';
import {verifyEvmSignedEnvelope,normalizeEvmEnvelope} from './I_Mortal-evm-signing-envelope.mjs';
import {verifyEvmWalletDeployment} from './evm-wallet-deployment.mjs';
import {walletPaidDexSubmission} from './wallet-gas-authorization.mjs';
import {captureManualExecutionJournal,captureManualExecutionProvider,snapshotManualBroadcasterOptions} from './I_Mortal-manual-executor-options.mjs';
import {snapshotManualPlanData} from './manual-plan-snapshot.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
function matchesJournalState(actual,expected,state){
 return actual.state===state&&Object.keys(expected).every(key=>key==='state'||actual[key]===expected[key]);
}
// Native-only broadcast and read-only reconciliation. No owner-key API exists.
export class EvmWalletBroadcaster{
 #provider;#journal;#manifest;#host;#wallet;#signedHistory;#reconciliation;
 constructor(options){
  let {provider,journal,manifest,nativeHost,nativeWallet,signedHistoryAdmission,reconciliationAuthority}=snapshotManualBroadcasterOptions(options);
  this.#signedHistory=signedHistoryAdmission===undefined?null:
   pinGateway(signedHistoryAdmission,['requireSignedHistory'],'PROTECTED_MANUAL_SIGNED_HISTORY_REQUIRED');
  this.#reconciliation=reconciliationAuthority===undefined?null:
   pinGateway(reconciliationAuthority,['requireReconciliationCurrent'],'EXECUTION_RECEIPT_AUTHORITY_REQUIRED');
  try{manifest=snapshotManualPlanData(manifest);}catch{throw Error('WALLET_DEPLOYMENT_NOT_CONFIGURED');}
  journal=captureManualExecutionJournal(journal);
  provider=captureManualExecutionProvider(provider);
  if(!provider?.broadcastTransaction||!journal?.transition||typeof nativeWallet?.verifyExecutionPolicy!=='function')throw Error('NATIVE_TRANSACTION_EXECUTOR_REQUIRED');
  this.#provider=provider;this.#journal=journal;this.#manifest=manifest;this.#host=nativeHost;this.#wallet=nativeWallet;
 }
 async submit(options){
  // I_Mortal deny before argument hooks or any new broadcast effect.
  requireAcceptedTreasuryJitSigning();
  const {caller,requestId,transaction,signedTransaction,intent}=options;
  if(['swap','sell'].includes(intent?.action)){
   return walletPaidDexSubmission({driver:this.#wallet,venue:intent.exchangeId??'wallet-swap',network:String(this.#manifest.chainId),wallet:this.#manifest.wallet,
    plan:{transaction:normalizeEvmEnvelope(transaction),signedTransaction,requestId},authorization:{caller,intent},
    validate:scope=>this.#wallet.verifyExecutionPolicy({manifest:this.#manifest,caller:scope.authorization.caller,transaction:scope.plan.transaction,intent:scope.authorization.intent}),
    submit:scope=>this.#submit({caller:scope.authorization.caller,requestId:scope.plan.requestId,transaction:scope.plan.transaction,signedTransaction:scope.plan.signedTransaction,intent:scope.authorization.intent})});
  }
  return this.#submit({caller,requestId,transaction,signedTransaction,intent});
 }
 async #submit({caller,requestId,transaction,signedTransaction,intent}){
  if(this.#host?.liveExecutionEnabled!==true)throw Error('LIVE_EXECUTION_DISABLED');
  const tx=normalizeEvmEnvelope(transaction),who=Object.freeze(structuredClone(caller)),m=this.#manifest;
  const deployment=await verifyEvmWalletDeployment({caller:who,manifest:m,provider:this.#provider,nativeHost:this.#host,nativeWallet:this.#wallet});
  // The agent signs an outer call to the controlled wallet contract. It never
  // substitutes its EOA for the user's wallet or broadcasts arbitrary transfers.
  if(tx.to!==deployment.address||tx.chainId!==String(m.chainId)||!verifyEvmSignedEnvelope(tx,signedTransaction,deployment.delegatedSigner))throw Error('WALLET_EXECUTION_MISMATCH');
  const reference=keccak256(signedTransaction);
  let row;
  try{row=snapshotManualSignedJournal(this.#journal.read(who,requestId));}catch{throw Error('EXECUTION_RESERVATION_REQUIRED');}
  if(row.request_id!==requestId||row.account!==who.accountId||row.device!==who.ownerDeviceId||
     row.session!==who.sessionId||row.tx_hash.toLowerCase()!==reference||row.nonce!==tx.nonce||
     row.chain!==tx.chainId||row.signer!==deployment.delegatedSigner.toLowerCase())throw Error('EXECUTION_RESERVATION_REQUIRED');
  if(await this.#wallet.verifyExecutionPolicy({manifest:m,caller:who,transaction:tx,intent:structuredClone(intent),planDigest:row.plan_digest})!==true)throw Error('WALLET_EXECUTION_POLICY_REJECTED');
  if(this.#signedHistory!==null){
   const operation=new I_MortalBoundedOperation();
   try{
    const {value}=await operation.wait(()=>this.#signedHistory.invoke('requireSignedHistory',who,row));
    if(value!==true||!matchesJournalState(snapshotManualSignedJournal(this.#journal.read(who,requestId)),row,'signed'))
     throw Error('PROTECTED_MANUAL_SIGNED_HISTORY_REQUIRED');
    this.#signedHistory.current();
   }catch{throw Error('PROTECTED_MANUAL_SIGNED_HISTORY_REQUIRED');}
   finally{operation.retire();}
  }
  this.#journal.transition(who,requestId,'signed','broadcasting',reference);
  let persisted;
  try{persisted=snapshotManualReconciliationJournal(this.#journal.read(who,requestId));}catch{throw Error('EXECUTION_RESERVATION_REQUIRED');}
  if(!matchesJournalState(persisted,row,'broadcasting'))throw Error('EXECUTION_RESERVATION_REQUIRED');
  try{
   const result=await this.#provider.broadcastTransaction(signedTransaction);
   if(result?.hash?.toLowerCase()!==reference)throw Error();
   this.#journal.transition(who,requestId,'broadcasting','pending',reference);
   return Object.freeze({submitted:true,status:'pending',reference,requestId});
  }catch{this.#journal.transition(who,requestId,'broadcasting','uncertain',reference);throw Error('WALLET_BROADCAST_UNCERTAIN');}
 }
 async reconcile(options){
  return this.#reconcile(options);
 }
 async reconcileAndRecord(options,record){
  if(typeof record!=='function'||types.isProxy(record))throw Error('EXECUTION_RECEIPT_UNAVAILABLE');
  return this.#reconcile(options,record);
 }
 async #reconcile(options,record){
  const operation=this.#reconciliation===null?null:new I_MortalBoundedOperation();
  try{return await this.#reconcileWithinBudget(options,record,operation);}
  finally{operation?.retire();}
 }
 async #reconcileWithinBudget({caller,requestId,confirmations=2},record,operation){
  if(!Number.isSafeInteger(confirmations)||confirmations<2)throw Error('INVALID_CONFIRMATION_POLICY');
  let who,row;
  const readJournal=()=>snapshotManualReconciliationJournal(this.#journal.read(who,requestId));
  try{
   who=snapshotManualPlanData(caller);
   if(typeof requestId!=='string'||/^[A-Za-z0-9_.:-]{1,160}$/.exec(requestId)?.[0]!==requestId)
    throw Error('EXECUTION_RECEIPT_UNAVAILABLE');
   row=readJournal();
  }catch{throw Error('EXECUTION_RECEIPT_UNAVAILABLE');}
  const m=this.#manifest;
  if(row.request_id!==requestId||row.account!==who.accountId||row.device!==who.ownerDeviceId||row.session!==who.sessionId||row.chain!==String(m.chainId)||row.signer!==getAddress(m.delegatedSigner).toLowerCase())throw Error('EXECUTION_RECEIPT_UNAVAILABLE');
  const requireCurrent=async(action,state,argument=null)=>{
   if(operation===null)return;
   try{
    const owner=I_MortalCallerIdentity(who);
    const binding=digest({protocol:'imortal-manual-reconciliation-v2',owner,requestId,
     chainId:row.chain,reference:row.tx_hash.toLowerCase(),planDigest:row.plan_digest,action,state,argument});
    const {value}=await operation.wait(()=>this.#reconciliation.invoke('requireReconciliationCurrent',owner,binding));
    if(value!==true)throw Error();
   }catch{throw Error('EXECUTION_RECEIPT_AUTHORITY_REQUIRED');}
  };
  const requireJournalState=state=>{
   try{if(matchesJournalState(readJournal(),row,state))return;}catch{}
   throw Error('EXECUTION_RECEIPT_UNCERTAIN');
  };
  const protectedReads=operation!==null;
  const readProvider=async(kind,state,call,argument=null)=>{
   if(!protectedReads)return decodeReconciliation(call(),kind);
   await requireCurrent(kind,state,argument);
   requireJournalState(state);
   let decoded;
   try{
    ({value:decoded}=await operation.wait(()=>decodeReconciliation(call(),kind)));
   }catch{throw Error('EXECUTION_RECEIPT_UNCERTAIN');}
   await requireCurrent(kind,state,argument);
   requireJournalState(state);
   return decoded;
  };
  const network=await readProvider('network',row.state,()=>this.#provider.getNetwork());
  if(network.chainId!==row.chain)throw Error('EXECUTION_RECEIPT_UNAVAILABLE');
  const terminal=['confirmed','failed'].includes(row.state);
  const unverified=async()=>{
   if(terminal)throw Error('EXECUTION_RECEIPT_REORG_REQUIRES_REVIEW');
   await requireCurrent('release',row.state);
   requireJournalState(row.state);
   return {status:row.state,reference:row.tx_hash,confirmed:false};
  };
  const readReceipt=state=>readProvider('receipt',state,()=>this.#provider.getTransactionReceipt(row.tx_hash),row.tx_hash);
  const receipt=await readReceipt(row.state);
  if(!receipt)return unverified();
  if(receipt.hash?.toLowerCase()!==row.tx_hash.toLowerCase()||!/^0x[\da-f]{64}$/i.test(receipt.blockHash)||!Number.isSafeInteger(receipt.blockNumber)||receipt.blockNumber<0||![0,1].includes(receipt.status))throw Error('UNVERIFIED_EXECUTION_RECEIPT');
  const isCanonical=async state=>{
   const readHead=()=>readProvider('head',state,()=>this.#provider.getBlockNumber());
   const readBlock=()=>readProvider('block',state,()=>this.#provider.getBlock(receipt.blockNumber),receipt.blockNumber);
   // Protected reads are sequential so a revoked first read cannot leave a
   // second provider call already in flight.
   const [head,block]=protectedReads?[await readHead(),await readBlock()]:
    await Promise.all([decodeReconciliation(this.#provider.getBlockNumber(),'head'),
     decodeReconciliation(this.#provider.getBlock(receipt.blockNumber),'block')]);
   return block?.hash===receipt.blockHash&&head>=receipt.blockNumber&&head-receipt.blockNumber>=confirmations-1;
  };
  const isExpectedNetwork=async state=>
   (await readProvider('network',state,()=>this.#provider.getNetwork())).chainId===row.chain;
  if(!await isCanonical(row.state)||!await isExpectedNetwork(row.state))return unverified();
  const status=receipt.status===1?'confirmed':'failed';
  const chainSettlement=Object.freeze({chainId:row.chain,transactionHash:row.tx_hash,
   blockNumber:receipt.blockNumber,blockHash:receipt.blockHash});
  const outcome=Object.freeze({status,chainSettlement});
  if(!terminal)await requireCurrent('transition',row.state,outcome);
  requireJournalState(row.state);
  // A process interrupted during broadcast keeps its reservation and hash.
  // Recovery reads the chain, never re-signs or automatically rebroadcasts.
  if(row.state==='broadcasting'){
   this.#journal.transition(who,requestId,'broadcasting','uncertain',row.tx_hash);
   requireJournalState('uncertain');
  }
  if(!terminal)this.#journal.transition(who,requestId,row.state==='broadcasting'?'uncertain':row.state,status,row.tx_hash);
  else if(row.state!==status)throw Error('EXECUTION_RECEIPT_REORG_REQUIRES_REVIEW');
  requireJournalState(status);
  // Persistence can overlap a reorg. Withhold the result without retrying the
  // write if the canonical settlement or provider chain has since changed.
  const requireCurrentSettlement=async()=>{
   const current=await readReceipt(status);
   if(!current||Object.keys(receipt).some(key=>current[key]!==receipt[key])||
      !await isCanonical(status)||!await isExpectedNetwork(status))throw Error('EXECUTION_RECEIPT_REORG_REQUIRES_REVIEW');
   requireJournalState(status);
  };
  await requireCurrentSettlement();
  const result={status,reference:row.tx_hash,confirmed:status==='confirmed',blockNumber:receipt.blockNumber,
   chainSettlement};
  if(record){
   await requireCurrent('publish',status,outcome);
   requireJournalState(status);
   const writerOperation=operation??new I_MortalBoundedOperation();
   try{
    const receipt=Object.freeze({caller:who,requestId,reference:row.tx_hash,status,chainSettlement});
    await writerOperation.wait(()=>operation===null?record(receipt):record(receipt,operation));
   }catch{throw Error('EXECUTION_RECEIPT_UNCERTAIN');}
   finally{if(operation===null)writerOperation.retire();}
   // The writer is outside the chain read. Recheck without writing again.
   await requireCurrentSettlement();
  }
  await requireCurrent('release',status,outcome);
  requireJournalState(status);
  return result;
 }
}
