// Presentation only. History does not authorize transactions or fee collection.
import {transactionExplorer,validChainSettlement} from './transaction-explorer.mjs';
const terminal=status=>['confirmed','failed','cancelled'].includes(status);
const time=row=>new Date(row.updatedAt??row.createdAt).getTime()||0;
const details=row=>row.details??row;
const settled=fee=>['charged','refunded'].includes(fee.status);
const reference=value=>/^0x[\da-fA-F]{64}$/.test(value)?value.toLowerCase():value;
const group=fee=>JSON.stringify([fee.kind,fee.asset,fee.network]);
function mergeFees(older,newer){
 const a=Array.isArray(older)?older:[],b=Array.isArray(newer)?newer:[];
 const paid=new Map();for(const fee of [...a,...b].filter(settled))paid.set(JSON.stringify([group(fee),fee.status,fee.reference??null,fee.amount]),fee);
 const known=new Set([...paid.values()].map(group)),pending=new Map();
 for(const fee of [...a,...b])if(!settled(fee)&&!known.has(group(fee)))pending.set(group(fee),fee);
 return [...pending.values(),...paid.values()];
}
export function mergeTransaction(prior,incoming){
 if(!prior)return incoming;
 // Keep logical record IDs. A batch transaction can contain multiple legitimate
 // records with the same hash; deduplicating by hash would hide that activity.
 let preferred=time(incoming)>=time(prior)?incoming:prior;
 if(terminal(prior.status)&&!terminal(incoming.status))preferred=prior;
 if(terminal(incoming.status)&&!terminal(prior.status))preferred=incoming;
 let notice=prior.historyNotice??incoming.historyNotice;
 if(terminal(prior.status)&&terminal(incoming.status)&&prior.status!==incoming.status){preferred=prior;notice='Conflicting receipt statuses. Network verification is required.';}
 const other=preferred===prior?incoming:prior;
 if(['type','network','asset','amount','direction'].some(k=>prior[k]!==undefined&&incoming[k]!==undefined&&prior[k]!==incoming[k]))return {...preferred,historyNotice:'Conflicting transaction details. Network verification is required.'};
 const p=details(preferred),o=details(other),merged={...other,...preferred};
 merged.reference=preferred.reference||other.reference||null;
 merged.details={origin:p.origin??o.origin,venue:p.venue??o.venue,from:p.from??o.from,to:p.to??o.to,fees:mergeFees(o.fees,p.fees)};
 if(prior.reference&&incoming.reference&&reference(prior.reference)!==reference(incoming.reference)){merged.reference=prior.reference;notice='Conflicting transaction references. Network verification is required.';}
 if(details(prior).origin&&details(incoming).origin&&details(prior).origin!==details(incoming).origin){merged.details.origin=details(prior).origin;notice='Conflicting activity source labels. Verification is required.';}
 const costs=new Map();for(const fee of merged.details.fees.filter(settled)){const key=JSON.stringify([group(fee),fee.status,fee.reference??null]);if(costs.has(key)&&costs.get(key)!==fee.amount)notice='Conflicting fee receipts. Keep the references and request verification.';costs.set(key,fee.amount);}
 if(notice)merged.historyNotice=notice;
 return merged;
}
export function mergeTransactionRows(existing,batches){
 const result=new Map(existing.map(row=>[row.id,row]));
 for(const batch of batches)for(const row of batch)result.set(row.id,mergeTransaction(result.get(row.id),row));
 return [...result.values()].sort((a,b)=>(new Date(b.createdAt).getTime()||0)-(new Date(a.createdAt).getTime()||0)||String(a.id).localeCompare(String(b.id)));
}
export function historyPage(value){return value&&Array.isArray(value.transactions)&&typeof value.hasMore==='boolean'&&value.transactions.length<=50&&value.transactions.every(row=>row&&typeof row.id==='string'&&row.id&&typeof row.type==='string'&&typeof row.status==='string'&&typeof row.amount==='string'&&typeof row.asset==='string'&&typeof row.network==='string');}

const walletAction=type=>['swap','sell','send','receive','buy','qr-payment'].includes(type);
const settlement=status=>status==='confirmed'||status==='failed';
export function applyVerifiedSettlementPage(current,page){
 if(!historyPage(page)||page.synchronization!=='verified-source'||!Array.isArray(page.verifiedSettlementIds)||
    page.verifiedSettlementIds.length>50)throw Error('TRANSACTION_HISTORY_UNAVAILABLE');
 const records=new Map(page.transactions.map(row=>[row.id,row]));
 const ids=new Set(page.verifiedSettlementIds);
 if(records.size!==page.transactions.length||ids.size!==page.verifiedSettlementIds.length)throw Error('TRANSACTION_HISTORY_UNAVAILABLE');
 for(const id of ids){
  const row=records.get(id);
  if(typeof id!=='string'||!row||row.mode!=='live'||!walletAction(row.type)||!settlement(row.status)||
     typeof row.reference!=='string'||!row.reference)throw Error('TRANSACTION_HISTORY_UNAVAILABLE');
 }
 for(const id of records.keys())current.delete(id);
 for(const id of ids)current.set(id,records.get(id));
 return current;
}

export function updateSettlementEvidence(previous,page){
 try{return applyVerifiedSettlementPage(new Map(previous),page);}catch{return new Map();}
}

// Keep the cached record intact. Only current, matching native evidence can
// supply a terminal settlement label or confirmed fee to the display.
export function transactionForDisplay(row,evidence){
 if(!walletAction(row.type)||row.mode==='paper')return row;
 const current=evidence.get(row.id),d=details(row),verifiedDetails=current&&details(current);
 if(current&&!row.historyNotice&&typeof row.reference==='string'&&reference(row.reference)===reference(current.reference)&&
    ['type','status','network','asset','amount','direction','counterAsset','counterAmount','tokenContract','counterTokenContract'].every(key=>(row[key]??null)===(current[key]??null))&&
    ['origin','venue','from','to'].every(key=>(d[key]??null)===(verifiedDetails[key]??null))){
  return {...row,details:{...d,fees:verifiedDetails.fees}};
 }
 const fees=Array.isArray(d.fees)?d.fees.map(fee=>settled(fee)?{...fee,status:'unavailable'}:fee):[];
 if(!settlement(row.status))return {...row,details:{...d,fees}};
 return {...row,status:'verification required',details:{...d,fees},
  historyNotice:row.historyNotice??'Current settlement evidence is unavailable. Keep the transaction reference for review.'};
}

export function completedTransactionReceipt(row,evidence){
 const current=evidence.get(row.id);
 const proof=current?.chainSettlement;
 if(row.status!=='confirmed'||row.mode!=='live'||!walletAction(row.type)||current?.mode!=='live'||
    !validChainSettlement(proof)||proof.blockNumber===undefined||proof.blockHash===undefined||
    transactionForDisplay(row,evidence).status!=='confirmed')return null;
 // A provider order ID can differ from the chain hash. A reference that
 // itself has the chain's transaction-hash format must identify this receipt.
 if(validChainSettlement({chainId:proof.chainId,transactionHash:current.reference})&&
    reference(current.reference)!==reference(proof.transactionHash))return null;
 const explorer=transactionExplorer(proof);
 if(!explorer)return null;
 return {transaction:{...current,network:explorer.network},explorer};
}
