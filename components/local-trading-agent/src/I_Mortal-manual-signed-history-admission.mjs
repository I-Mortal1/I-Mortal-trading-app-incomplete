import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical} from './I_Mortal-public-canonical.mjs';
import {ProtectedTransactionHistoryIndex} from './I_Mortal-protected-history-index.mjs';
import {snapshotManualSignedJournal} from './I_Mortal-reconciliation-reply.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const code='PROTECTED_MANUAL_SIGNED_HISTORY_REQUIRED';
const deny=()=>{throw Error(code);};

export class ProtectedManualSignedHistoryAdmission{
 #mapping;#checkpoints;#index;

 constructor({mapping,checkpoints,records}){
  if(new Set([mapping,checkpoints,records]).size!==3)deny();
  this.#mapping=pinGateway(mapping,['readSettlementTarget'],code);
  this.#checkpoints=pinGateway(checkpoints,['readCurrent'],code);
  this.#index=new ProtectedTransactionHistoryIndex(checkpoints,records);
 }

 async requireSignedHistory(caller,execution){
  const operation=new I_MortalBoundedOperation();
  try{
   const owner=I_MortalCallerIdentity(caller),row=snapshotManualSignedJournal(execution);
   if(row.account!==owner.accountId||row.device!==owner.ownerDeviceId||row.session!==owner.sessionId)deny();
   const reference=row.tx_hash.toLowerCase(),recordId='manual:'+row.request_id;
   const invoke=async(port,method,...args)=>{
    const {value}=await operation.wait(()=>port.invoke(method,...args));
    return publicReply(value);
   };
   const readMapping=()=>invoke(this.#mapping,'readSettlementTarget',owner,row.request_id);
   const mapped=await readMapping();
   if(!mapped||!Number.isSafeInteger(mapped.page)||mapped.page<1||mapped.page>1000||
      canonical(mapped)!==canonical({...owner,requestId:row.request_id,recordId,reference,
       chainId:row.chain,planDigest:row.plan_digest,page:mapped.page}))deny();
   const query=Object.freeze({page:mapped.page});
   const checkpoint=()=>invoke(this.#checkpoints,'readCurrent',owner,query);
   const expected=await checkpoint();
   if(expected===null)deny();
   const {value:page}=await operation.wait(()=>this.#index.readPage(owner,query));
   const record=page.transactions.find(item=>item.id===recordId);
   if(!record||record.status!=='signed'||record.origin!=='manual'||record.mode!=='live'||
      record.reference!==reference||canonical(await readMapping())!==canonical(mapped)||
      canonical(await checkpoint())!==canonical(expected))deny();
   this.#mapping.current();
   this.#checkpoints.current();
   operation.assertCurrent();
   return true;
  }catch{deny();}
  finally{operation.retire();}
 }
}
