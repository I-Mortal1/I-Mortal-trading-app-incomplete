import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical,digest} from './I_Mortal-public-canonical.mjs';
import {ProtectedTransactionHistoryIndex} from './I_Mortal-protected-history-index.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_MANUAL_SIGNED_HISTORY_PAGE_REQUIRED';
const deny=()=>{throw Error(code);};
const exact=(value,pattern)=>typeof value==='string'&&pattern.exec(value)?.[0]===value;

export class ProtectedManualSignedHistoryPageResolver{
 #authority;#mapping;#checkpoints;#index;#rollover;

 constructor({authority,mapping,checkpoints,records,rollover}){
  if(new Set([authority,mapping,checkpoints,records,rollover]).size!==5)deny();
  this.#authority=pinGateway(authority,['requirePageCurrent'],code);
  this.#mapping=pinGateway(mapping,['readSettlementTarget'],code);
  this.#checkpoints=pinGateway(checkpoints,['readCurrent'],code);
  this.#index=new ProtectedTransactionHistoryIndex(checkpoints,records);
  this.#rollover=rollover===undefined?null:pinGateway(rollover,['rollOver'],code);
 }

 async resolveSignedHistoryPage(caller,input){
  const operation=new I_MortalBoundedOperation();
  try{
   const owner=I_MortalCallerIdentity(caller),selection=publicReply(input);
   if(!selection||Object.keys(selection).sort().join(',')!=='chainId,planDigest,recordId,reference,requestId'||
      !exact(selection.requestId,/^[A-Za-z0-9_.:-]{1,153}$/)||selection.recordId!=='manual:'+selection.requestId||
      !exact(selection.chainId,/^[1-9][0-9]{0,15}$/)||!exact(selection.planDigest,/^[a-f0-9]{64}$/)||
      !exact(selection.reference,/^0x[a-f0-9]{64}$/))deny();
   const invoke=async(port,name,...args)=>
    publicReply((await operation.wait(()=>port.invoke(name,...args))).value);
   const requireCurrent=async page=>{
    const binding=digest({protocol:'imortal-manual-signed-history-page-v1',owner,selection,page});
    if(await invoke(this.#authority,'requirePageCurrent',owner,binding)!==true)deny();
    this.#mapping.current();
    this.#checkpoints.current();
    this.#rollover?.current();
   };
   const readMapping=()=>invoke(this.#mapping,'readSettlementTarget',owner,selection.requestId);
   await requireCurrent(null);
   const mapping=await readMapping();
   if(mapping!==null&&(!Number.isSafeInteger(mapping.page)||mapping.page<1||mapping.page>1000||
      canonical(mapping)!==canonical({...owner,...selection,page:mapping.page})))deny();

   const traversed=[];
   for(let page=mapping?.page??1;page<=1000;page++){
    await requireCurrent(page);
    const query=Object.freeze({page});
    const checkpoint=()=>invoke(this.#checkpoints,'readCurrent',owner,query);
    let before=await checkpoint();
    if(before===null&&page!==1)deny();
    const stored=before===null?{hasMore:false,transactions:[]}:
     (await operation.wait(()=>this.#index.readPage(owner,query))).value;
    const existing=stored.transactions.find(row=>row.id===selection.recordId);
    if(existing&&(mapping===null||existing.status!=='signed'||existing.origin!=='manual'||
       existing.mode!=='live'||existing.reference!==selection.reference))deny();
    if(!existing&&stored.transactions.length===50){
     if(mapping!==null||page===1000)deny();
     if(!stored.hasMore){
      if(this.#rollover===null)deny();
      await requireCurrent(page+1);
      if(await readMapping()!==null||canonical(await checkpoint())!==canonical(before))deny();
      if(await invoke(this.#rollover,'rollOver',owner,page)!==page+1)deny();
      await requireCurrent(page);
      const linked=await checkpoint();
      const {value}=await operation.wait(()=>this.#index.readPage(owner,query));
      if(linked?.revision!==before.revision+1||!value.hasMore||
         canonical(value.transactions)!==canonical(stored.transactions)||
         canonical(await checkpoint())!==canonical(linked))deny();
      before=linked;
     }
     traversed.push({page,before,checkpoint});
     continue;
    }

    for(const entry of traversed){
     await requireCurrent(entry.page);
     if(canonical(await entry.checkpoint())!==canonical(entry.before))deny();
    }
    await requireCurrent(page);
    if(canonical(await readMapping())!==canonical(mapping)||canonical(await checkpoint())!==canonical(before))deny();
    this.#authority.current();
    this.#mapping.current();
    this.#checkpoints.current();
    this.#rollover?.current();
    operation.assertCurrent();
    return page;
   }
   deny();
  }catch{deny();}
  finally{operation.retire();}
 }
}
