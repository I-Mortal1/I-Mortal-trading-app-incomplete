// Public record validation only. No encryption, storage or key-provider imports.
import {publicReply} from './public-native-reply.mjs';
import {canonical} from './I_Mortal-public-canonical.mjs';
import {validChainSettlement} from '../../account-authentication-host/wwwroot/transaction-explorer.mjs';
const text=(v,max=160)=>typeof v==='string'&&v.length>0&&v.length<=max&&!/[\x00-\x1f\x7f]/.test(v);
const amount=v=>typeof v==='string'&&/^(0|[1-9]\d{0,77})(?:\.\d{1,30})?$/.test(v);
const fields=['id','type','status','network','asset','amount','direction','reference','createdAt','updatedAt','counterAsset','counterAmount','origin','venue','from','to','amountFormat','fees','mode','chainSettlement','tokenContract','counterTokenContract'];
export function transactionRecord(input){
 const row=JSON.parse(JSON.stringify(publicReply(input)));
 if(Object.keys(row).some(k=>!fields.includes(k))||!text(row.id)||!['swap','sell','send','receive','buy','qr-payment'].includes(row.type)||!['pending','signed','submitted','confirmed','failed','cancelled','uncertain'].includes(row.status)||!text(row.network,100)||!text(row.asset)||!amount(row.amount)||!['in','out','exchange'].includes(row.direction)||!['agent','manual','external'].includes(row.origin)||!['live','paper'].includes(row.mode)||!Number.isSafeInteger(row.createdAt)||!Number.isSafeInteger(row.updatedAt)||row.createdAt<0||row.updatedAt<row.createdAt||row.reference!==null&&!text(row.reference,256)||row.counterAmount!==undefined&&!amount(row.counterAmount)||row.counterAsset!==undefined&&!text(row.counterAsset)||!['display','base-units'].includes(row.amountFormat)||!Array.isArray(row.fees)||row.fees.length>16)throw Error('TRANSACTION_RECORD_REJECTED');
 for(const k of ['venue','from','to'])if(row[k]!==undefined&&row[k]!==null&&!text(row[k],256))throw Error('TRANSACTION_RECORD_REJECTED');
 if(row.status==='signed'&&row.reference===null)throw Error('SIGNED_EXECUTION_HASH_REQUIRED');
 for(const contract of [row.tokenContract,row.counterTokenContract])
  if(contract!==undefined&&(typeof contract!=='string'||
     /^0x[0-9a-f]{40}$/i.exec(contract)?.[0]!==contract))throw Error('TRANSACTION_RECORD_REJECTED');
 if(row.counterTokenContract!==undefined&&(!row.counterAsset||!row.counterAmount))throw Error('TRANSACTION_RECORD_REJECTED');
 if(row.chainSettlement!==undefined&&(row.mode!=='live'||!['confirmed','failed'].includes(row.status)||
    !validChainSettlement(row.chainSettlement)))throw Error('TRANSACTION_SETTLEMENT_REJECTED');
 for(const f of row.fees)if(Object.keys(f).some(k=>!['kind','status','amount','asset','network','reference','includedInPlatformFee'].includes(k))||!['network','platform','exchange','builder','bridge'].includes(f.kind)||!['estimated','reserved','charged','refunded','waived','unavailable'].includes(f.status)||f.amount!==null&&!amount(f.amount)||!text(f.asset)||!text(f.network,100)||f.reference!==undefined&&f.reference!==null&&!text(f.reference,256)||f.includedInPlatformFee!==undefined&&typeof f.includedInPlatformFee!=='boolean')throw Error('TRANSACTION_FEE_REJECTED');
 if(Buffer.byteLength(JSON.stringify(row))>4096)throw Error('TRANSACTION_RECORD_TOO_LARGE');
 return row;
}

// Only unchanged rows read back from storage can carry this read's evidence.
export function verifiedSettlementIds(verified, stored){
 if(!Array.isArray(stored)||stored.length>50)throw Error('TRANSACTION_PAGE_REJECTED');
 const indexed=new Map();
 for(const row of verified){
  if(indexed.has(row.id))throw Error('TRANSACTION_SOURCE_SCOPE_REQUIRED');
  indexed.set(row.id,row);
 }
 const matches=new Set(),seen=new Set();
 for(const input of stored){
  const row=transactionRecord(input),fresh=indexed.get(row.id);
  if(seen.has(row.id))throw Error('TRANSACTION_PAGE_REJECTED');
  seen.add(row.id);
  if(fresh&&row.mode==='live'&&row.reference&&['confirmed','failed'].includes(row.status)&&canonical(row)===canonical(fresh))
   matches.add(row.id);
 }
 return [...matches];
}
