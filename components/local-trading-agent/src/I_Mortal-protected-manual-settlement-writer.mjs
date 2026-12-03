// Unselected terminal settlement writer for an independently admitted host.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {ProtectedTransactionHistoryIndex} from './I_Mortal-protected-history-index.mjs';
import {ProtectedTransactionHistoryPublisher} from './I_Mortal-protected-history-publisher.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_MANUAL_SETTLEMENT_HISTORY_DENIED_OR_UNCERTAIN';
const deny=()=>{throw Error(code);};
const fields=(value,expected)=>value&&Object.keys(value).sort().join(',')===expected;
const hash=value=>typeof value==='string'&&/^0x[0-9a-f]{64}$/i.exec(value)?.[0]===value;
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_.:-]{1,160}$/.exec(value)?.[0]===value;
const scopeFields=['accountId','ownerDeviceId','sessionId','agentId'];
const pendingStates=new Set(['pending','submitted','signed','uncertain']);

export class ProtectedManualSettlementHistoryWriter{
 #authority;#targets;#checkpoints;#index;#publisher;

 constructor({authority,targets,checkpoints,records,commit}){
  if(new Set([authority,targets,checkpoints,records,commit]).size!==5)deny();
  this.#authority=pinGateway(authority,['requireSettlementCurrent'],code);
  this.#targets=pinGateway(targets,['resolveSettlementTarget'],code);
  this.#checkpoints=pinGateway(checkpoints,['readCurrent'],code);
  this.#index=new ProtectedTransactionHistoryIndex(checkpoints,records);
  this.#publisher=new ProtectedTransactionHistoryPublisher({authority,checkpoints,records,commit});
 }

 async recordVerifiedSettlement(input,budget){
  const operation=new I_MortalBoundedOperation(budget);
  try{
   const item=publicReply(input);
   if(!fields(item,'caller,chainSettlement,reference,requestId,status')||!id(item.requestId)||
      !hash(item.reference)||!['confirmed','failed'].includes(item.status))deny();
   const owner=I_MortalCallerIdentity(item.caller),chain=item.chainSettlement;
   if(!fields(chain,'blockHash,blockNumber,chainId,transactionHash')||!hash(chain.blockHash)||
      !Number.isSafeInteger(chain.blockNumber)||chain.blockNumber<0||
      typeof chain.chainId!=='string'||/^[1-9][0-9]{0,19}$/.exec(chain.chainId)?.[0]!==chain.chainId||
      !hash(chain.transactionHash)||chain.transactionHash.toLowerCase()!==item.reference.toLowerCase())deny();
   const binding=digest({protocol:'imortal-manual-settlement-history-v1',owner,requestId:item.requestId,
    reference:item.reference,status:item.status,chainSettlement:chain});
   const invoke=async(port,method,...args)=>{
    const {value}=await operation.wait(()=>port.invoke(method,...args));
    return publicReply(value);
   };
   const requireCurrent=async()=>{
    if(await invoke(this.#authority,'requireSettlementCurrent',owner,binding)!==true)deny();
    this.#targets.current();
    this.#checkpoints.current();
   };
   const target=async()=>{
    const result=await invoke(this.#targets,'resolveSettlementTarget',owner,item.requestId,binding);
    if(!fields(result,'accountId,agentId,chainId,ownerDeviceId,page,recordId,reference,requestId,sessionId,status')||
       scopeFields.some(field=>result[field]!==owner[field])||result.requestId!==item.requestId||
       result.reference!==item.reference||result.chainId!==chain.chainId||result.status!==item.status||!id(result.recordId)||
       !Number.isSafeInteger(result.page)||result.page<1||result.page>1000)deny();
    return result;
   };

   await requireCurrent();
   const selected=await target(),query=Object.freeze({page:selected.page});
   const checkpoint=()=>invoke(this.#checkpoints,'readCurrent',owner,query);
   const previous=await checkpoint();
   if(previous===null)deny();
   const {value:page}=await operation.wait(()=>this.#index.readPage(owner,query));
   if(canonical(await checkpoint())!==canonical(previous))deny();

   const index=page.transactions.findIndex(row=>row.id===selected.recordId);
   if(index<0)deny();
   const existing=page.transactions[index];
   if(existing.mode!=='live'||existing.origin!=='manual'||!hash(existing.reference)||
      existing.reference.toLowerCase()!==item.reference.toLowerCase())deny();
   const next=transactionRecord({...existing,status:item.status,chainSettlement:chain});
   const same=canonical(existing)===canonical(next);
   if(!same&&(!pendingStates.has(existing.status)||existing.chainSettlement!==undefined))deny();
   if(canonical(await target())!==canonical(selected))deny();
   await requireCurrent();
   let settledCheckpoint=previous;
   if(!same){
    const transactions=[...page.transactions];
    transactions[index]=next;
    const {value}=await operation.wait(()=>this.#publisher.publishFromCheckpoint(
     owner,{page:query.page,hasMore:page.hasMore,transactions},previous,operation,
    ));
    settledCheckpoint=value;
   }
   if(canonical(await target())!==canonical(selected))deny();
   await requireCurrent();
   if(canonical(await checkpoint())!==canonical(settledCheckpoint))deny();
   this.#authority.current();
   this.#targets.current();
   operation.assertCurrent();
  }catch{deny();}
  finally{operation.retire();}
 }
}
