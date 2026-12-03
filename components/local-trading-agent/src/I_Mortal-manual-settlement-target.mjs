// Read-only composition for an unselected protected settlement host.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical} from './I_Mortal-public-canonical.mjs';
import {snapshotManualReconciliationJournal} from './I_Mortal-reconciliation-reply.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_MANUAL_SETTLEMENT_TARGET_REQUIRED';
const deny=()=>{throw Error(code);};
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;
const identifier=/^[A-Za-z0-9_.:-]{1,160}$/;
const digest=/^[a-f0-9]{64}$/;
const transactionHash=/^0x[a-f0-9]{64}$/;
const scope=['accountId','agentId','ownerDeviceId','sessionId'];

export class ProtectedManualSettlementTargetResolver{
 #authority;#registry;#journal;

 constructor({authority,registry,journal}){
  if(new Set([authority,registry,journal]).size!==3)deny();
  this.#authority=pinGateway(authority,['requireSettlementCurrent'],code);
  this.#registry=pinGateway(registry,['readSettlementTarget'],code);
  this.#journal=pinGateway(journal,['read'],code);
 }

 async resolveSettlementTarget(caller,requestId,binding){
  const operation=new I_MortalBoundedOperation();
  try{
   const owner=I_MortalCallerIdentity(caller);
   if(!exact(requestId,identifier)||!exact(binding,digest))deny();
   const invoke=async(port,method,...args)=>{
    this.#authority.current();
    this.#registry.current();
    this.#journal.current();
    const {value}=await operation.wait(()=>port.invoke(method,...args));
    return value;
   };
   const requireCurrent=async()=>{
    if(await invoke(this.#authority,'requireSettlementCurrent',owner,binding)!==true)deny();
   };
   const readMapping=async()=>{
    const row=publicReply(await invoke(this.#registry,'readSettlementTarget',owner,requestId));
    if(!row||Object.keys(row).sort().join(',')!==
       'accountId,agentId,chainId,ownerDeviceId,page,planDigest,recordId,reference,requestId,sessionId'||
       scope.some(field=>row[field]!==owner[field])||row.requestId!==requestId||
       !exact(row.planDigest,digest)||!exact(row.reference,transactionHash)||!exact(row.recordId,identifier)||
       !Number.isSafeInteger(row.page)||row.page<1||row.page>1000)deny();
    return row;
   };
   const readExecution=async mapping=>{
    const row=snapshotManualReconciliationJournal(await invoke(this.#journal,'read',owner,requestId));
    if(row.request_id!==requestId||row.account!==owner.accountId||row.device!==owner.ownerDeviceId||
       row.session!==owner.sessionId||row.plan_digest!==mapping.planDigest||row.chain!==mapping.chainId||
       row.tx_hash.toLowerCase()!==mapping.reference||!['confirmed','failed'].includes(row.state))deny();
    return row;
   };

   await requireCurrent();
   const mapping=await readMapping(),execution=await readExecution(mapping);
   await requireCurrent();
   if(canonical(await readMapping())!==canonical(mapping)||
      canonical(await readExecution(mapping))!==canonical(execution))deny();
   await requireCurrent();
   this.#authority.current();
   this.#registry.current();
   this.#journal.current();
   operation.assertCurrent();
   const {page,recordId,reference,chainId}=mapping;
   return Object.freeze({...owner,requestId,page,recordId,reference,chainId,status:execution.state});
  }catch{deny();}
  finally{operation.retire();}
 }
}
