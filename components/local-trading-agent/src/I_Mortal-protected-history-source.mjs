// Pending native composition. Each port must be independently admitted by the protected host.
import {randomUUID} from 'node:crypto';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {I_MortalCallerIdentity} from './caller-identity.mjs';
import {digest} from './I_Mortal-public-canonical.mjs';
import {transactionRecord} from './I_Mortal-transaction-record.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {publicReply} from './public-native-reply.mjs';

const errorCode='VERIFIED_TRANSACTION_SOURCE_REQUIRED';
const deny=()=>{throw Error(errorCode);};
const settlement=row=>row.mode==='live'&&['confirmed','failed'].includes(row.status);

export class ProtectedTransactionHistorySource{
 #authority;#index;#settlement;

 constructor(authority,index,settlementVerifier){
  if(new Set([authority,index,settlementVerifier]).size!==3)deny();
  this.#authority=pinGateway(authority,['requireCurrent'],errorCode);
  this.#index=pinGateway(index,['readPage'],errorCode);
  this.#settlement=pinGateway(settlementVerifier,['verifyBatch'],errorCode);
 }

 async readVerified(caller,request){
  const operation=new I_MortalBoundedOperation();
  try{
   const owner=I_MortalCallerIdentity(caller),query=publicReply(request);
   if(!query||Object.keys(query).join(',')!=='page'||!Number.isSafeInteger(query.page)||query.page<1||query.page>1000)deny();
   const page=Object.freeze({page:query.page});
   const invoke=async(port,method,...args)=>{
    const {value}=await operation.wait(()=>port.invoke(method,...args));
    return publicReply(value);
   };
   const requireCurrent=async()=>{
    if(await invoke(this.#authority,'requireCurrent',owner)!==true)deny();
    this.#index.current();
    this.#settlement.current();
   };

   await requireCurrent();
   const indexed=await invoke(this.#index,'readPage',owner,page);
   if(!indexed||Object.keys(indexed).sort().join(',')!=='accountId,hasMore,ownerDeviceId,page,sessionId,transactions'||
      indexed.accountId!==owner.accountId||indexed.ownerDeviceId!==owner.ownerDeviceId||
      indexed.sessionId!==owner.sessionId||indexed.page!==page.page||
      typeof indexed.hasMore!=='boolean'||!Array.isArray(indexed.transactions)||indexed.transactions.length>50)deny();
   const rows=indexed.transactions.map(transactionRecord);
   if(new Set(rows.map(row=>row.id)).size!==rows.length)deny();

   const claims=rows.filter(row=>settlement(row)&&row.reference).map(row=>Object.freeze({
    recordDigest:digest(row),
    record:Object.freeze({...row,fees:Object.freeze(row.fees.map(fee=>Object.freeze({...fee})))}),
   }));
   let accepted=new Set();
   if(claims.length){
    await requireCurrent();
    const challenge=Object.freeze({caller:owner,page:page.page,nonce:randomUUID(),claims:Object.freeze(claims)});
    const evidence=await invoke(this.#settlement,'verifyBatch',challenge);
    if(!evidence||Object.keys(evidence).sort().join(',')!=='challengeDigest,verifiedRecordDigests'||
       evidence.challengeDigest!==digest(challenge)||!Array.isArray(evidence.verifiedRecordDigests)||
       evidence.verifiedRecordDigests.length>claims.length)deny();
    accepted=new Set(evidence.verifiedRecordDigests);
    const expected=new Set(claims.map(claim=>claim.recordDigest));
    if(accepted.size!==evidence.verifiedRecordDigests.length||[...accepted].some(pin=>!expected.has(pin)))deny();
   }

   await requireCurrent();
   operation.assertCurrent();
   return {accountId:owner.accountId,ownerDeviceId:owner.ownerDeviceId,hasMore:indexed.hasMore,
    transactions:rows.filter(row=>!settlement(row)||accepted.has(digest(row)))};
  }catch{deny();}
  finally{operation.retire();}
 }
}
