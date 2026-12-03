import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {canonical} from './I_Mortal-public-canonical.mjs';
import {snapshotManualSignedJournal} from './I_Mortal-reconciliation-reply.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';
import {pinGateway} from './pinned-gateway.mjs';

const code='PROTECTED_MANUAL_SIGNED_HISTORY_DENIED_OR_UNCERTAIN';
const deny=()=>{throw Error(code);};

export function createManualSignedHistoryPublication(publication,journal){
 const ports=pinGateway(publication,['resolveSignedHistoryPage','recordSignedHistory'],code);
 const execution=pinGateway(journal,['read'],code);
 return async(caller,requestId,planDigest,draft)=>{
  const operation=new I_MortalBoundedOperation();
  try{
   const owner=I_MortalCallerIdentity(caller),record=transactionRecord(draft);
   if(typeof requestId!=='string'||/^[A-Za-z0-9_.:-]{1,153}$/.exec(requestId)?.[0]!==requestId||
      record.id!=='manual:'+requestId||record.status!=='signed'||record.origin!=='manual'||record.mode!=='live')deny();
   const invoke=async(port,name,...args)=>{
    const {value}=await operation.wait(()=>port.invoke(name,...args));
    return value;
   };
   const read=async()=>snapshotManualSignedJournal(await invoke(execution,'read',owner,requestId));
   const before=await read();
   if(before.request_id!==requestId||before.account!==owner.accountId||before.device!==owner.ownerDeviceId||
      before.session!==owner.sessionId||before.plan_digest!==planDigest||before.tx_hash.toLowerCase()!==record.reference)deny();
   const selection=Object.freeze({requestId,planDigest,chainId:before.chain,recordId:record.id,reference:record.reference});
   const page=await invoke(ports,'resolveSignedHistoryPage',owner,selection);
   if(!Number.isSafeInteger(page)||page<1||page>1000||canonical(await read())!==canonical(before))deny();
   if(await invoke(ports,'recordSignedHistory',Object.freeze({
    caller:owner,requestId,planDigest,chainId:before.chain,page,record,
   }))!==undefined||canonical(await read())!==canonical(before))deny();
   ports.current();
   execution.current();
   operation.assertCurrent();
  }catch{deny();}
  finally{operation.retire();}
 };
}
