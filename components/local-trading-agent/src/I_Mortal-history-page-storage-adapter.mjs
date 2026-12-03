// Unselected protected-host adapter. Chunk writes must be immutable and
// durable. The independently admitted manifest port owns the atomic CAS.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {frameHistoryPage,restoreHistoryPage} from './I_Mortal-history-page-storage-frame.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';

const code='PROTECTED_HISTORY_STORAGE_DENIED_OR_UNCERTAIN';
const deny=()=>{throw Error(code);};
const digestString=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const fields=(value,expected)=>value&&Object.keys(value).sort().join(',')===expected;

function scopedPage(owner,request){
 const query=publicReply(request);
 if(!fields(query,'page')||!Number.isSafeInteger(query.page)||query.page<1||query.page>1000)deny();
 return Object.freeze({accountId:owner.accountId,ownerDeviceId:owner.ownerDeviceId,sessionId:owner.sessionId,page:query.page});
}

function chunkRef(scope,revision,pageDigest,index){
 return digest({protocol:'imortal-protected-history-storage-slot-v1',scope,revision,pageDigest,index});
}

export class ProtectedHistoryStorageAdapter{
 #authority;#chunks;#manifests;

 constructor({authority,chunks,manifests}){
  if(new Set([authority,chunks,manifests]).size!==3)deny();
  this.#authority=pinGateway(authority,['requireCurrent'],code);
  this.#chunks=pinGateway(chunks,['putImmutable','read'],code);
  this.#manifests=pinGateway(manifests,['readCurrent','compareAndPublish'],code);
 }

 ports(){
  return Object.freeze({
   checkpoints:Object.freeze({readCurrent:(...args)=>this.#readCurrent(...args)}),
   records:Object.freeze({readPage:(...args)=>this.#readPage(...args)}),
   commit:Object.freeze({compareAndPublish:(...args)=>this.#compareAndPublish(...args)}),
  });
 }

 async #run(caller,action,run,budget){
  const operation=new I_MortalBoundedOperation(budget);
  try{
   const owner=I_MortalCallerIdentity(caller);
   const invoke=async(port,method,...args)=>(await operation.wait(()=>port.invoke(method,...args))).value;
   const requireCurrent=async(scope,expected)=>{
    if(await invoke(this.#authority,'requireCurrent',owner,action,scope,expected)!==true)deny();
    this.#chunks.current();
    this.#manifests.current();
   };
   const readManifest=async scope=>{
    const value=publicReply(await invoke(this.#manifests,'readCurrent',owner,scope));
    if(value===null)return null;
    if(!fields(value,'checkpoint,manifest'))deny();
    const {checkpoint,manifest}=value;
    if(!fields(checkpoint,'accountId,checkpointDigest,ownerDeviceId,page,pageDigest,revision,sessionId')||
       Object.keys(scope).some(key=>checkpoint[key]!==scope[key])||!Number.isSafeInteger(checkpoint.revision)||checkpoint.revision<1||
       !digestString(checkpoint.pageDigest)||!digestString(checkpoint.checkpointDigest)||
       !fields(manifest,'byteLength,chunkDigests,pageDigest,payloadDigest,protocol,revision')||
       manifest.protocol!=='imortal-protected-history-storage-v1'||manifest.revision!==checkpoint.revision||
       manifest.pageDigest!==checkpoint.pageDigest||!digestString(manifest.payloadDigest)||
       !Number.isSafeInteger(manifest.byteLength)||manifest.byteLength<1||manifest.byteLength>262144||
       !Array.isArray(manifest.chunkDigests)||manifest.chunkDigests.length!==Math.ceil(manifest.byteLength/32768)||
       !manifest.chunkDigests.every(digestString))deny();
    return value;
   };
   const readFrame=async(scope,manifest,binding)=>{
    const chunks=[];
    for(let index=0;index<manifest.chunkDigests.length;index++){
     await requireCurrent(scope,binding);
     const ref=chunkRef(scope,manifest.revision,manifest.pageDigest,index);
     chunks.push(await invoke(this.#chunks,'read',owner,scope,ref));
    }
    const page=restoreHistoryPage({manifest,chunks},manifest.revision,manifest.pageDigest);
    if(Object.keys(scope).some(key=>page[key]!==scope[key]))deny();
    return page;
   };
   const result=await run({owner,invoke,requireCurrent,readManifest,readFrame});
   operation.assertCurrent();
   return result;
  }catch{deny();}
  finally{operation.retire();}
 }

 #readCurrent(caller,request){
  return this.#run(caller,'read-checkpoint',async({owner,requireCurrent,readManifest})=>{
   const scope=scopedPage(owner,request);
   await requireCurrent(scope,null);
   const state=await readManifest(scope);
   await requireCurrent(scope,state?.checkpoint??null);
   return state?.checkpoint??null;
  });
 }

 #readPage(caller,request,expected){
  return this.#run(caller,'read-page',async({owner,requireCurrent,readManifest,readFrame})=>{
   const scope=scopedPage(owner,request),checkpoint=publicReply(expected);
   await requireCurrent(scope,checkpoint);
   const state=await readManifest(scope);
   if(!state||canonical(state.checkpoint)!==canonical(checkpoint))deny();
   const page=await readFrame(scope,state.manifest,checkpoint);
   if(canonical(await readManifest(scope))!==canonical(state))deny();
   await requireCurrent(scope,checkpoint);
   return page;
  });
 }

 #compareAndPublish(caller,input,budget){
  return this.#run(caller,'publish',async({owner,invoke,requireCurrent,readManifest,readFrame})=>{
   const intent=publicReply(input);
   if(!fields(intent,'page,pageDigest,previous,revision')||
      !fields(intent.page,'accountId,hasMore,ownerDeviceId,page,sessionId,transactions')||
      !Number.isSafeInteger(intent.revision)||intent.revision<1||!digestString(intent.pageDigest))deny();
   const scope=scopedPage(owner,{page:intent.page.page});
   if(Object.keys(scope).some(key=>intent.page[key]!==scope[key]))deny();
   const {transactions,hasMore}=intent.page;
   if(typeof hasMore!=='boolean'||!Array.isArray(transactions)||transactions.length>50||
      (hasMore&&(scope.page===1000||transactions.length!==50)))deny();
   const rows=transactions.map(transactionRecord);
   if(new Set(rows.map(row=>row.id)).size!==rows.length)deny();
   const {manifest,chunks}=frameHistoryPage({...scope,hasMore,transactions:rows},intent.revision);
   if(manifest.pageDigest!==intent.pageDigest)deny();
   const binding=Object.freeze({revision:intent.revision,pageDigest:intent.pageDigest});
   await requireCurrent(scope,binding);
   const previous=await readManifest(scope);
   if(canonical(intent.previous)!==canonical(previous?.checkpoint??null)||
      intent.revision!==(previous?.checkpoint.revision??0)+1)deny();
   for(const chunk of chunks){
    await requireCurrent(scope,binding);
    const ref=chunkRef(scope,manifest.revision,manifest.pageDigest,chunk.index);
    if(await invoke(this.#chunks,'putImmutable',owner,scope,ref,chunk)!==true)deny();
   }
   if(canonical(await readFrame(scope,manifest,binding))!==canonical(intent.page))deny();
   await requireCurrent(scope,binding);
   const expected=previous===null?null:Object.freeze(previous.checkpoint);
   const ack=publicReply(await invoke(this.#manifests,'compareAndPublish',owner,scope,expected,manifest));
   if(!fields(ack,'checkpointDigest,pageDigest,revision')||ack.revision!==manifest.revision||
      ack.pageDigest!==manifest.pageDigest||!digestString(ack.checkpointDigest))deny();
   const committed=await readManifest(scope);
   if(!committed||canonical(committed.checkpoint)!==canonical({...scope,...ack})||
      canonical(committed.manifest)!==canonical(manifest))deny();
   await requireCurrent(scope,binding);
   return ack;
  },budget);
 }
}
