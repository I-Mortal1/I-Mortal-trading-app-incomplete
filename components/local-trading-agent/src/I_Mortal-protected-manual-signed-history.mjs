// Unselected protected-host writer for history before network submission.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {ProtectedTransactionHistoryIndex} from './I_Mortal-protected-history-index.mjs';
import {ProtectedTransactionHistoryPublisher} from './I_Mortal-protected-history-publisher.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_MANUAL_SIGNED_HISTORY_DENIED_OR_UNCERTAIN';
const deny=()=>{throw Error(code);};
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;

export class ProtectedManualSignedHistoryWriter{
 #authority;#mapping;#checkpoints;#index;#publisher;

 constructor({authority,mapping,checkpoints,records,commit}){
  if(new Set([authority,mapping,checkpoints,records,commit]).size!==5)deny();
  this.#authority=pinGateway(authority,['requireSignedHistoryCurrent'],code);
  this.#mapping=pinGateway(mapping,['bindSettlementTarget'],code);
  this.#checkpoints=pinGateway(checkpoints,['readCurrent'],code);
  this.#index=new ProtectedTransactionHistoryIndex(checkpoints,records);
  this.#publisher=new ProtectedTransactionHistoryPublisher({authority,checkpoints,records,commit});
 }

 async recordSignedHistory(input){
  const operation=new I_MortalBoundedOperation();
  try{
   const item=publicReply(input);
   if(!item||Object.keys(item).sort().join(',')!=='caller,chainId,page,planDigest,record,requestId'||
      !exact(item.requestId,/^[A-Za-z0-9_.:-]{1,153}$/)||
      !exact(item.chainId,/^[1-9][0-9]{0,15}$/)||!exact(item.planDigest,/^[a-f0-9]{64}$/)||
      !Number.isSafeInteger(item.page)||item.page<1||item.page>1000)deny();
   const owner=I_MortalCallerIdentity(item.caller),record=transactionRecord(item.record);
   if(record.id!=='manual:'+item.requestId||record.origin!=='manual'||record.mode!=='live'||
      record.status!=='signed'||!exact(record.reference,/^0x[a-f0-9]{64}$/))deny();
   const query=Object.freeze({page:item.page});
   const target=Object.freeze({requestId:item.requestId,planDigest:item.planDigest,chainId:item.chainId,
    page:item.page,recordId:record.id,reference:record.reference});
   const binding=digest({protocol:'imortal-manual-signed-history-v1',owner,target,record});
   const invoke=async(port,method,...args)=>{
    const {value}=await operation.wait(()=>port.invoke(method,...args));
    return value;
   };
   const requireCurrent=async()=>{
    if(await invoke(this.#authority,'requireSignedHistoryCurrent',owner,binding)!==true)deny();
    this.#mapping.current();
    this.#checkpoints.current();
   };
   const checkpoint=async()=>publicReply(await invoke(this.#checkpoints,'readCurrent',owner,query));
   await requireCurrent();
   let expected=await checkpoint();
   const page=expected===null?{hasMore:false,transactions:[]}:
    (await operation.wait(()=>this.#index.readPage(owner,query))).value;
   if(canonical(await checkpoint())!==canonical(expected))deny();
   const existing=page.transactions.find(row=>row.id===record.id);
   if(existing&&canonical(existing)!==canonical(record))deny();
   if(!existing&&(page.transactions.length>=50||!expected&&item.page!==1))deny();

   await requireCurrent();
   // Reserve the exact destination before publishing. An interrupted attempt
   // may leave a reservation, so a retry must use the same destination.
   const observedIds=Object.freeze(page.transactions.map(row=>row.id));
   if(await invoke(this.#mapping,'bindSettlementTarget',owner,target,observedIds)!==undefined)deny();
   await requireCurrent();
   if(!existing){
    const {value}=await operation.wait(()=>this.#publisher.publishFromCheckpoint(
     owner,{page:item.page,hasMore:page.hasMore,transactions:[...page.transactions,record]},expected,
    ));
    expected=value;
   }
   await requireCurrent();
   if(canonical(await checkpoint())!==canonical(expected))deny();
   this.#authority.current();
   this.#mapping.current();
   operation.assertCurrent();
  }catch{deny();}
  finally{operation.retire();}
 }
}
