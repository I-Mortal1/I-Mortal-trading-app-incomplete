import {previewMode} from './wallet-api.mjs';
import {getPreferences} from './wallet-preferences.mjs';
import {transactionReceipt,transactionSummary} from './transaction-view.mjs';
import {mergeTransactionRows,applyVerifiedSettlementPage,completedTransactionReceipt} from './transaction-history-model.mjs';
import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';

const $=id=>document.getElementById(id);
const receiptDialog=$('transaction-receipt-dialog'),receiptContent=$('transaction-receipt-content');
let settlementEvidence=new Map(),page=1,hasMore=false,loading=false,epoch=0,receiptId=null;
let loadedRecordIds=new Set();
let refreshing=false,refreshQueued=false,sessionSuspended=false,pageActive=true,refreshTimer=null;
const checking='Checking blockchain settlement…';

function closeReceipt(){
 receiptId=null;
 if(receiptDialog.open)receiptDialog.close();
 receiptContent.replaceChildren();
}
function renderReceipt(){
 if(receiptId===null)return;
 if(refreshing||refreshQueued){
  const status=document.createElement('p');
  status.setAttribute('role','status');
  status.textContent=checking;
  receiptContent.replaceChildren(status);
  return;
 }
 const row=settlementEvidence.get(receiptId),receipt=row&&completedTransactionReceipt(row,settlementEvidence);
 if(!receipt){closeReceipt();return;}
 receiptContent.replaceChildren(transactionReceipt(receipt,{hideBalances:getPreferences().hideBalances}));
}
function openReceipt(id){
 receiptId=id;
 renderReceipt();
 if(receiptId!==null&&!receiptDialog.open)receiptDialog.showModal();
}

function render(){
 const origin=$('transactions-origin').value,type=$('transactions-type').value;
 const checkingHistory=refreshing||refreshQueued;
 const sorted=checkingHistory?[]:mergeTransactionRows([],[[...settlementEvidence.values()]]);
 const completed=sorted.map(row=>completedTransactionReceipt(row,settlementEvidence)).filter(Boolean);
 const visible=completed.filter(({transaction})=>
  (origin==='all'||transaction.origin===origin)&&(type==='all'||transaction.type===type));
 const list=$('transaction-history'),empty=$('transaction-empty');
 list.replaceChildren();
 empty.hidden=checkingHistory||visible.length>0;
 empty.querySelector('h3').textContent=completed.length?'No matching transactions.':'No verified transactions yet.';
 empty.querySelector('p').textContent=completed.length?'Change filters or load more transactions.':'Transactions appear after blockchain settlement is verified.';
 for(const {transaction} of visible)
  list.append(transactionSummary(transaction,()=>openReceipt(transaction.id),{hideBalances:getPreferences().hideBalances}));
 $('transactions-more').hidden=!hasMore;
 $('transactions-more').disabled=loading;
 renderReceipt();
}
function clear(){
 epoch++;settlementEvidence.clear();loadedRecordIds.clear();page=1;hasMore=false;loading=false;
 refreshing=false;refreshQueued=false;
 $('transactions-status').textContent='';
 $('transactions-refresh').disabled=false;
 closeReceipt();
 render();
}

async function load(refresh){
 if(sessionSuspended)return;
 if(loading){
  if(refresh&&!refreshQueued){refreshQueued=true;render();}
  return;
 }
 const status=$('transactions-status'),current=epoch;
 if(previewMode||!hasNativeTradingTransport(window)){
  clear();
  status.textContent=previewMode?'Design preview. No account transactions are loaded.':'Open the native I-Mortal app to view verified transactions.';
  return;
 }
 loading=true;refreshing=refresh;render();$('transactions-refresh').disabled=true;
 status.textContent=checking;
 const first=refresh?1:page,last=refresh?Math.max(1,page-1):page;
 const evidence=refresh?new Map():new Map(settlementEvidence);
 const recordIds=refresh?new Set():new Set(loadedRecordIds);
 try{
  for(let requested=first;requested<=last;requested++){
   const result=await nativeTradingRequest('transaction-history',{page:requested});
   if(current!==epoch)return;
   applyVerifiedSettlementPage(evidence,result);
   for(const {id} of result.transactions){
    if(recordIds.has(id))throw Error('TRANSACTION_HISTORY_UNAVAILABLE');
    recordIds.add(id);
   }
   page=requested+1;
   hasMore=result.hasMore&&requested<1000;
   if(!hasMore)break;
  }
  settlementEvidence=evidence;
  loadedRecordIds=recordIds;
  status.textContent='';
 }catch{
  if(current===epoch){
   settlementEvidence.clear();loadedRecordIds.clear();page=1;hasMore=false;
   status.textContent='Verified transaction history is temporarily unavailable.';
  }
 }finally{
  if(current===epoch){
   loading=false;refreshing=false;
   if(refreshQueued){refreshQueued=false;void load(true);}
   else {$('transactions-refresh').disabled=false;render();}
  }
 }
}

$('transaction-receipt-close').addEventListener('click',closeReceipt);
receiptDialog.addEventListener('close',()=>{if(!receiptDialog.open){receiptId=null;receiptContent.replaceChildren();}});
$('transactions-refresh').addEventListener('click',()=>void load(true));
$('transactions-type').addEventListener('change',render);
$('transactions-origin').addEventListener('change',render);
$('transactions-more').addEventListener('click',()=>{if(hasMore)void load(false);});
window.addEventListener('imortal-transactions-open',()=>{if(!refreshing)void load(true);});
window.addEventListener('imortal-transactions-updated',()=>{if(!$('activity').hidden)void load(true);});
window.addEventListener('imortal-preferences-change',render);
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&!$('activity').hidden)void load(true);});
function suspendHistory(){
 sessionSuspended=true;
 clear();
}
for(const name of ['imortal-session-ended','imortal-account-access-lost']){
 window.addEventListener(name,suspendHistory);
}
window.addEventListener('imortal-account-loaded',()=>{
 if(!pageActive)return;
 sessionSuspended=false;
 clear();
 if(!previewMode&&!document.hidden&&!$('activity').hidden)void load(true);
});

function startHistoryPolling(){
 if(refreshTimer!==null)return;
 refreshTimer=window.setInterval(()=>{
  if(!document.hidden&&!$('activity').hidden&&!loading)void load(true);
 },15000);
}
window.addEventListener('pagehide',()=>{
 pageActive=false;
 if(refreshTimer!==null){
  window.clearInterval(refreshTimer);
  refreshTimer=null;
 }
 suspendHistory();
});
window.addEventListener('pageshow',event=>{
 pageActive=true;
 if(event.persisted)startHistoryPolling();
});
startHistoryPolling();
