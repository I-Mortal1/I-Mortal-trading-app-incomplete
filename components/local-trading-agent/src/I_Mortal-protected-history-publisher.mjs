// Unselected protected-host candidate. The commit port must enforce its own
// authorization and atomically compare the checkpoint and publish the page.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {ProtectedTransactionHistoryIndex} from './I_Mortal-protected-history-index.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_HISTORY_PUBLICATION_DENIED_OR_UNCERTAIN';
const deny=()=>{throw Error(code);};
const sha256=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
// Called only on snapshots already validated to contain plain, acyclic data.
function freezeSnapshot(value){
 if(value!==null&&typeof value==='object'){
  for(const field of Object.values(value))freezeSnapshot(field);
  Object.freeze(value);
 }
 return value;
}

export class ProtectedTransactionHistoryPublisher{
 #authority;#checkpoint;#records;#commit;#index;

 constructor({authority,checkpoints,records,commit}){
  if(new Set([authority,checkpoints,records,commit]).size!==4)deny();
  this.#authority=pinGateway(authority,['requireCurrent'],code);
  this.#checkpoint=pinGateway(checkpoints,['readCurrent'],code);
  this.#records=pinGateway(records,['readPage'],code);
  this.#commit=pinGateway(commit,['compareAndPublish'],code);
  this.#index=new ProtectedTransactionHistoryIndex(checkpoints,records);
 }

 async publish(caller,draft){
  return this.#publish(caller,draft,undefined);
 }

 async publishFromCheckpoint(caller,draft,checkpoint,budget){
  if(checkpoint===undefined)deny();
  return this.#publish(caller,draft,checkpoint,budget);
 }

 async #publish(caller,draft,checkpoint,budget){
  const operation=new I_MortalBoundedOperation(budget);
  try{
   const owner=I_MortalCallerIdentity(caller),input=publicReply(draft);
   const expectedCheckpoint=checkpoint===undefined?undefined:canonical(publicReply(checkpoint));
   if(Object.keys(input).sort().join(',')!=='hasMore,page,transactions'||
      !Number.isSafeInteger(input.page)||input.page<1||input.page>1000||
      typeof input.hasMore!=='boolean'||!Array.isArray(input.transactions)||
      input.transactions.length>50||(input.hasMore&&(input.page===1000||input.transactions.length!==50)))deny();
   const transactions=input.transactions.map(transactionRecord);
   if(new Set(transactions.map(row=>row.id)).size!==transactions.length)deny();
   const query=Object.freeze({page:input.page});
   const scope={accountId:owner.accountId,ownerDeviceId:owner.ownerDeviceId,sessionId:owner.sessionId,...query};
   // Pass only immutable public data to the port. It cannot change the
   // payload after its digest has been calculated.
   const page=freezeSnapshot(publicReply({...scope,hasMore:input.hasMore,transactions}));
   const invoke=async(port,method,...args)=>{
    const {value}=await operation.wait(()=>port.invoke(method,...args));
    return publicReply(value);
   };
   const requireCurrent=async intent=>{
    if(await invoke(this.#authority,'requireCurrent',owner,query,intent)!==true)deny();
    this.#checkpoint.current();
    this.#records.current();
    this.#commit.current();
   };
   const readCheckpoint=async()=>{
    const row=await invoke(this.#checkpoint,'readCurrent',owner,query);
    if(row===null)return null;
    if(Object.keys(row).sort().join(',')!=='accountId,checkpointDigest,ownerDeviceId,page,pageDigest,revision,sessionId'||
       Object.keys(scope).some(key=>row[key]!==scope[key])||!Number.isSafeInteger(row.revision)||row.revision<1||
       !sha256(row.checkpointDigest)||!sha256(row.pageDigest))deny();
    return row;
   };
   await requireCurrent(null);
   const previous=await readCheckpoint();
   if(expectedCheckpoint!==undefined&&canonical(previous)!==expectedCheckpoint)deny();
   const revision=(previous?.revision??0)+1;
   if(!Number.isSafeInteger(revision))deny();
   const pageDigest=digest({protocol:'imortal-protected-history-page-v1',revision,page});
   const intent=freezeSnapshot(publicReply({previous,revision,pageDigest,page}));
   await requireCurrent(intent);
   const ack=budget===undefined?await invoke(this.#commit,'compareAndPublish',owner,intent):
    await invoke(this.#commit,'compareAndPublish',owner,intent,operation);
   if(!ack||Object.keys(ack).sort().join(',')!=='checkpointDigest,pageDigest,revision'||
      ack.revision!==revision||ack.pageDigest!==pageDigest||!sha256(ack.checkpointDigest))deny();
   const expected={...scope,...ack};
   if(canonical(await readCheckpoint())!==canonical(expected))deny();
   // Verify the exact persisted payload under the reader's existing
   // independent before-and-after checkpoint checks.
   const {value:persisted}=await operation.wait(()=>this.#index.readPage(owner,query));
   if(canonical(persisted)!==canonical(page))deny();
   if(canonical(await readCheckpoint())!==canonical(expected))deny();
   await requireCurrent(intent);
   operation.assertCurrent();
   return publicReply(expected);
  }catch{deny();}
  finally{operation.retire();}
 }
}
