// Stage the successor before linking it. The protected commit port owns CAS.
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {ProtectedTransactionHistoryIndex} from './I_Mortal-protected-history-index.mjs';
import {ProtectedTransactionHistoryPublisher} from './I_Mortal-protected-history-publisher.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_HISTORY_ROLLOVER_DENIED_OR_UNCERTAIN';
const deny=()=>{throw Error(code);};

export class ProtectedHistoryPageRollover{
 #authority;#checkpoints;#index;#publisher;

 constructor({authority,checkpoints,records,commit}){
  this.#authority=pinGateway(authority,['requireRolloverCurrent'],code);
  this.#checkpoints=pinGateway(checkpoints,['readCurrent'],code);
  this.#index=new ProtectedTransactionHistoryIndex(checkpoints,records);
  this.#publisher=new ProtectedTransactionHistoryPublisher({authority,checkpoints,records,commit});
 }

 async rollOver(caller,page){
  const operation=new I_MortalBoundedOperation();
  try{
   const owner=I_MortalCallerIdentity(caller);
   if(!Number.isSafeInteger(page)||page<1||page>=1000)deny();
   const next=page+1;
   const invoke=async(port,name,...args)=>
    publicReply((await operation.wait(()=>port.invoke(name,...args))).value);
   const requireCurrent=async(phase,parent,successor)=>{
    const binding=digest({protocol:'imortal-history-rollover-v1',owner,page,next,phase,parent,successor});
    if(await invoke(this.#authority,'requireRolloverCurrent',owner,binding)!==true)deny();
    this.#checkpoints.current();
   };
   const readCheckpoint=number=>invoke(this.#checkpoints,'readCurrent',owner,Object.freeze({page:number}));
   const read=async number=>{
    const checkpoint=await readCheckpoint(number);
    if(checkpoint===null)return {checkpoint,stored:null};
    const {value:stored}=await operation.wait(()=>this.#index.readPage(owner,{page:number}));
    if(canonical(await readCheckpoint(number))!==canonical(checkpoint))deny();
    return {checkpoint,stored};
   };
   const publish=async(number,hasMore,transactions,previous)=>
    (await operation.wait(()=>this.#publisher.publishFromCheckpoint(owner,{page:number,hasMore,transactions},previous))).value;

   await requireCurrent('read',null,null);
   const parent=await read(page);
   if(!parent.stored||parent.stored.transactions.length!==50)deny();
   let child=await read(next);
   let parentCheckpoint=parent.checkpoint;
   if(!parent.stored.hasMore){
    if(child.checkpoint===null){
     await requireCurrent('stage',parentCheckpoint,null);
     if(canonical(await readCheckpoint(page))!==canonical(parentCheckpoint))deny();
     const staged=await publish(next,false,[],null);
     child=await read(next);
     if(canonical(child.checkpoint)!==canonical(staged))deny();
    }
    if(child.checkpoint?.revision!==1||child.stored.hasMore||child.stored.transactions.length!==0)deny();
    await requireCurrent('link',parentCheckpoint,child.checkpoint);
    if(canonical(await readCheckpoint(next))!==canonical(child.checkpoint))deny();
    parentCheckpoint=await publish(page,true,parent.stored.transactions,parentCheckpoint);
   }else if(child.checkpoint===null)deny();

   await requireCurrent('release',parentCheckpoint,child.checkpoint);
   if(canonical(await readCheckpoint(page))!==canonical(parentCheckpoint)||
      canonical(await readCheckpoint(next))!==canonical(child.checkpoint))deny();
   this.#authority.current();
   this.#checkpoints.current();
   operation.assertCurrent();
   return next;
  }catch{deny();}
  finally{operation.retire();}
 }
}
