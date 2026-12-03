import test from 'node:test';import assert from 'node:assert/strict';
import {mergeTransactionRows,mergeTransaction,historyPage,updateSettlementEvidence,transactionForDisplay,completedTransactionReceipt} from '../account-authentication-host/wwwroot/transaction-history-model.mjs';
import {transactionExplorer} from '../account-authentication-host/wwwroot/transaction-explorer.mjs';
import {transactionRecord,verifiedSettlementIds} from '../local-trading-agent/src/I_Mortal-transaction-record.mjs';
const fee={kind:'network',status:'charged',amount:'0.0002',asset:'ETH',network:'base',reference:'gas-hash'};
const row=(id='one')=>({id,type:'swap',status:'confirmed',network:'base',asset:'ETH',amount:'1',direction:'exchange',reference:'tx-hash',createdAt:1000,updatedAt:1100,origin:'agent',fees:[fee]});
test('same logical record is merged without losing confirmed fees or hash',()=>{const old=row(),fresh={...row(),updatedAt:1200,reference:null,details:{origin:'agent',fees:[]}};const result=mergeTransaction(old,fresh);assert.equal(result.reference,'tx-hash');assert.deepEqual(result.details.fees,[fee]);});
test('a stale pending source cannot replace a completed record',()=>{const r=mergeTransaction(row(),{...row(),status:'pending',updatedAt:2000,fees:[]});assert.equal(r.status,'confirmed');assert.deepEqual(r.details.fees,[fee]);});
test('new confirmed costs replace estimates without counting estimated fees twice',()=>{const r=mergeTransaction({...row(),status:'pending',fees:[{...fee,status:'estimated',amount:'0.001',reference:null}]},row());assert.equal(r.details.fees.length,1);assert.equal(r.details.fees[0].amount,'0.0002');});
test('manual and incoming provenance survive server/native field layout changes',()=>{for(const origin of ['manual','external']){const r=mergeTransaction({...row(),origin,from:'sender',to:'recipient'}, {...row(),updatedAt:1200,details:{fees:[]},origin:undefined});assert.equal(r.details.origin,origin);assert.equal(r.details.from,'sender');assert.equal(r.details.to,'recipient');}});
test('separate records sharing a batch transaction hash are retained',()=>{assert.equal(mergeTransactionRows([],[['one','two'].map(id=>row(id))]).length,2);});
test('charged costs and refunds remain independently visible',()=>{const r=mergeTransaction(row(),{...row(),updatedAt:1200,fees:[{...fee,status:'refunded'}]});assert.deepEqual(r.details.fees.map(f=>f.status),['charged','refunded']);});
test('conflicting identity and terminal status require verification',()=>{assert.match(mergeTransaction(row(),{...row(),amount:'99'}).historyNotice,/Conflicting transaction details/);const r=mergeTransaction(row(),{...row(),status:'failed'});assert.equal(r.status,'confirmed');assert.match(r.historyNotice,/Conflicting receipt statuses/);});
test('malformed source pages are rejected independently',()=>{assert.equal(historyPage({transactions:[row()],hasMore:false}),true);for(const value of [{transactions:[],hasMore:'false'},{transactions:[null],hasMore:false},{transactions:[{id:'one'}],hasMore:false}])assert.equal(historyPage(value),false);});
test('conflicting transaction hashes, source labels and fee evidence are visible',()=>{const reference=mergeTransaction(row(),{...row(),reference:'different'});assert.equal(reference.reference,'tx-hash');assert.match(reference.historyNotice,/Conflicting transaction references/);const origin=mergeTransaction(row(),{...row(),origin:'manual'});assert.equal(origin.details.origin,'agent');assert.match(origin.historyNotice,/Conflicting activity source/);assert.match(mergeTransaction(row(),{...row(),fees:[{...fee,amount:'0.5'}]}).historyNotice,/Conflicting fee receipts/);});
test('Solana signatures and provider IDs remain case sensitive',()=>{assert.match(mergeTransaction({...row(),reference:'Abc123Signature'},{...row(),reference:'abc123signature'}).historyNotice,/Conflicting transaction references/);assert.equal(mergeTransaction({...row(),reference:'0x'+'A'.repeat(64)},{...row(),reference:'0x'+'a'.repeat(64)}).historyNotice,undefined);});

const live={...row(),mode:'live'};
const block={blockNumber:12,blockHash:'0x'+'c'.repeat(64)};
const page=(transactions=[live],ids=['one'])=>({transactions,hasMore:false,synchronization:'verified-source',verifiedSettlementIds:ids});
test('current evidence confirms the matching row and only its current fee evidence',()=>{
 const cached={...live,fees:[{...fee,reference:'old-fee'}]};
 const result=transactionForDisplay(cached,updateSettlementEvidence(new Map(),page()));
 assert.equal(result.status,'confirmed');
 assert.deepEqual(result.details.fees,[fee]);
});
test('unavailable or missing current evidence suppresses a cached terminal label and fee status',()=>{
 const initial=updateSettlementEvidence(new Map(),page());
 for(const response of [null,{...page(),synchronization:'unavailable'},page([live],[]),page([live],['wrong-id'])]){
  const result=transactionForDisplay(live,updateSettlementEvidence(initial,response));
  assert.equal(result.status,'verification required');
  assert.equal(result.reference,live.reference);
  assert.equal(result.details.fees[0].status,'unavailable');
  assert.equal(result.details.fees[0].reference,fee.reference);
 }
 assert.equal(live.status,'confirmed');
 assert.equal(live.fees[0].status,'charged');
});
test('fresh evidence cannot verify a conflicting row, a reused reference or a different amount',()=>{
 const evidence=updateSettlementEvidence(new Map(),page());
 for(const cached of [{...live,historyNotice:'Conflicting receipt statuses'}, {...live,id:'other'},
  {...live,amount:'2'}, {...live,reference:'other'}, {...live,to:'other'}, {...live,status:'failed'}]){
  assert.equal(transactionForDisplay(cached,evidence).status,'verification required');
 }
 assert.equal(transactionForDisplay({...live,mode:'paper'},evidence).status,'confirmed');
});
test('the native reply marks only exact live terminal records returned by storage',()=>{
 const current={...live,amountFormat:'display'};
 const orphaned={...current,id:'old'};
 assert.deepEqual(verifiedSettlementIds([current],[orphaned,current]),['one']);
 for(const stored of [{...current,amount:'2'}, {...current,updatedAt:1200},
  {...current,fees:[{...fee,amount:'0.001'}]}, {...current,status:'pending'}]){
  assert.deepEqual(verifiedSettlementIds([current],[stored]),[]);
 }
 assert.throws(()=>verifiedSettlementIds([current,current],[current]),/TRANSACTION_SOURCE_SCOPE_REQUIRED/);
 assert.throws(()=>verifiedSettlementIds([current],[current,current]),/TRANSACTION_PAGE_REJECTED/);
});
test('completed receipts require current blockchain evidence and reject exchange references alone',()=>{
 const hash='0x'+'a'.repeat(64);
 const current={...live,chainSettlement:{chainId:'1',transactionHash:hash,...block}};
 const evidence=updateSettlementEvidence(new Map(),page([current]));
 assert.equal(completedTransactionReceipt(current,evidence).explorer.url,'https://etherscan.io/tx/'+hash);
 assert.equal(completedTransactionReceipt(current,new Map()),null);
 assert.equal(completedTransactionReceipt(live,updateSettlementEvidence(new Map(),page())),null);
 const failed={...current,status:'failed'};
 assert.equal(completedTransactionReceipt(failed,updateSettlementEvidence(new Map(),page([failed]))),null);
});
test('explorer URLs come from the chain allowlist and a validated hash',()=>{
 const valid={chainId:'8453',transactionHash:'0x'+'a'.repeat(64)};
 assert.equal(transactionExplorer(valid).url,'https://basescan.org/tx/'+valid.transactionHash);
 for(const input of [{...valid,chainId:'https://example.com'}, {...valid,transactionHash:'javascript:alert(1)'},
  {...valid,transactionHash:valid.transactionHash+'/next'}, {...valid,explorerUrl:'https://example.com'}])
  assert.equal(transactionExplorer(input),null);
 const record={...live,amountFormat:'display',chainSettlement:valid};
 assert.deepEqual(transactionRecord(record).chainSettlement,valid);
 assert.throws(()=>transactionRecord({...record,status:'pending'}),/TRANSACTION_SETTLEMENT_REJECTED/);
});
test('verified chain IDs select the explorer path and receipt label',()=>{
 const hash='0x'+'a'.repeat(64);
 for(const [chainId,network,url] of [
  ['196','X Layer','https://www.oklink.com/x-layer/evm/tx/'],
  ['324','ZKsync','https://explorer.zksync.io/tx/'],
  ['99901','Elysium','https://elysium.kinetiq.xyz/explorer/tx/'],
  ['84532','Base Sepolia (testnet)','https://sepolia.basescan.org/tx/'],
 ]){
  const current={...live,venue:'uniswap',chainSettlement:{chainId,transactionHash:hash,...block}};
  const evidence=updateSettlementEvidence(new Map(),page([current]));
  const receipt=completedTransactionReceipt(current,evidence);
  assert.equal(receipt.transaction.network,network);
  assert.equal(receipt.explorer.url,url+hash);
 }
 assert.equal(transactionExplorer({chainId:'3240',transactionHash:hash}),null);
 assert.equal(transactionExplorer({chainId:324,transactionHash:hash}),null);
});
test('a completed receipt requires fresh block evidence and a matching on-chain reference',()=>{
 const hash='0x'+'a'.repeat(64);
 const current={...live,reference:hash,chainSettlement:{chainId:'324',transactionHash:hash,...block}};
 const receipt=record=>completedTransactionReceipt(record,updateSettlementEvidence(new Map(),page([record])));
 assert.ok(receipt(current));
 assert.ok(receipt({...current,reference:hash.toUpperCase().replace('0X','0x')}));
 assert.ok(receipt({...current,reference:'provider-order-17'}));
 for(const candidate of [
  {...current,chainSettlement:{...current.chainSettlement,blockNumber:undefined}},
  {...current,chainSettlement:{...current.chainSettlement,blockHash:undefined}},
  {...current,chainSettlement:{...current.chainSettlement,blockHash:'0x12'}},
  {...current,reference:'0x'+'d'.repeat(64)},
 ])assert.equal(receipt(candidate),null);
 assert.equal(completedTransactionReceipt({...current,mode:'paper'},updateSettlementEvidence(new Map(),page([current]))),null);
});
