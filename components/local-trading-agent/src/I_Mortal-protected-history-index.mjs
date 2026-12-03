// The native host must admit the authenticated checkpoint and protected page reader.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_HISTORY_INDEX_REQUIRED';
const deny=()=>{throw Error(code);};
const sha256=value=>typeof value==='string'&&value.length===64&&/^[a-f0-9]+$/.test(value);
const scopeMatches=(result,owner,page)=>result.accountId===owner.accountId&&
 result.ownerDeviceId===owner.ownerDeviceId&&result.sessionId===owner.sessionId&&result.page===page.page;

export class ProtectedTransactionHistoryIndex{
 #checkpoints;#records;

 constructor(checkpoints,records){
  if(checkpoints===records)deny();
  this.#checkpoints=pinGateway(checkpoints,['readCurrent'],code);
  this.#records=pinGateway(records,['readPage'],code);
 }

 async readPage(caller,request){
  const operation=new I_MortalBoundedOperation();
  try{
   const owner=I_MortalCallerIdentity(caller),query=publicReply(request);
   if(!query||Object.keys(query).join(',')!=='page'||!Number.isSafeInteger(query.page)||query.page<1||query.page>1000)deny();
   const page=Object.freeze({page:query.page});
   const invoke=async(port,method,...args)=>{
    const {value}=await operation.wait(()=>port.invoke(method,...args));
    return publicReply(value);
   };
   const checkpoint=async()=>{
    const row=await invoke(this.#checkpoints,'readCurrent',owner,page);
    if(!row||Object.keys(row).sort().join(',')!=='accountId,checkpointDigest,ownerDeviceId,page,pageDigest,revision,sessionId'||
       !scopeMatches(row,owner,page)||!Number.isSafeInteger(row.revision)||row.revision<1||
       !sha256(row.checkpointDigest)||!sha256(row.pageDigest))deny();
    return Object.freeze(row);
   };

   const before=await checkpoint();
   const stored=await invoke(this.#records,'readPage',owner,page,before);
   if(!stored||Object.keys(stored).sort().join(',')!=='accountId,hasMore,ownerDeviceId,page,sessionId,transactions'||
      !scopeMatches(stored,owner,page)||typeof stored.hasMore!=='boolean'||!Array.isArray(stored.transactions)||
      stored.transactions.length>50||(stored.hasMore&&(page.page===1000||stored.transactions.length!==50)))deny();
   const records=stored.transactions.map(transactionRecord);
   if(new Set(records.map(row=>row.id)).size!==records.length)deny();
   const result={...stored,transactions:records};
   if(digest({protocol:'imortal-protected-history-page-v1',revision:before.revision,page:result})!==before.pageDigest)deny();

   const after=await checkpoint();
   this.#records.current();
   if(canonical(before)!==canonical(after))deny();
   operation.assertCurrent();
   return result;
  }catch{deny();}
  finally{operation.retire();}
 }
}
