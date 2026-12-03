import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';
import {previewMode} from './wallet-api.mjs';
import {bindBankrKeyboard} from './bankr-keyboard.mjs?v=mobile-only-pads-20261015';
const $=id=>document.getElementById(id),dialog=$('bankr-club-dialog');let generation=0,busy=false,review=null,expiryTimer,live=false;
const native=()=>!previewMode&&hasNativeTradingTransport(window),dollars=value=>new Intl.NumberFormat(undefined,{style:'currency',currency:'USD'}).format(value);
const message=text=>$('bankr-credits-status').textContent=text;
function controls(){for(const id of ['bankr-credits-refresh','bankr-credits-review','bankr-credits-amount'])$(id).disabled=busy||!native();$('bankr-credits-fund-wallet').hidden=true;$('bankr-credits-copy-wallet').hidden=!review;$('bankr-credits-pay').hidden=!review;$('bankr-credits-pay').disabled=true;}
function clearReview(){review=null;clearTimeout(expiryTimer);$('bankr-credits-summary').textContent='';$('bankr-credits-consent').checked=false;controls();}
function showReview(value){
 if(!value||!['reviewed','submitting','confirmed','uncertain','rejected'].includes(value.status)||!/^\d{1,4}\.\d{2}$/.test(value.amountUsd)||!/^0x[0-9a-f]{40}$/i.test(value.wallet))throw Error('The credit purchase review could not be verified.');
 clearTimeout(expiryTimer);review=value;$('bankr-credits-summary').textContent=value.summary+' Bankr deposit address: '+value.wallet;$('bankr-credits-payment-state').textContent='Purchase status: '+value.status+(value.reference?' · '+value.reference:'');
 if(value.status==='reviewed')expiryTimer=setTimeout(()=>{clearReview();message('Review expired. Request a new review before approving.');},Math.max(0,value.expiresAt-Date.now()));
 controls();
}
async function run(action){if(action==='pay'){message('In-app credit payments are unavailable until protected device/HSM signing is verified.');return;}if(busy||!native())return;if(action==='pay'&&(!review||!$('bankr-credits-consent').checked||!live||!review.canPay))return;
 const current=++generation;busy=true;controls();message(action==='status'?'Checking Bankr credit balance…':action==='review'?'Preparing a credit purchase review…':'Approve this exact purchase in the native biometric prompt…');
 try{
  const payload=action==='review'?{amountUsd:$('bankr-credits-amount').value}:action==='pay'?{topupId:review.topupId,consent:true}:{};
  const result=await nativeTradingRequest('bankr-credits-'+action,payload);if(current!==generation)return;
  if(action==='status'){
   if(!Number.isFinite(result.balanceUsd)||!Number.isFinite(result.effectiveBalanceUsd))throw Error('Bankr returned an invalid credit balance.');
   live=result.liveTopupEnabled===true;$('bankr-credits-balance').textContent=dollars(result.balanceUsd);$('bankr-credits-available').textContent=dollars(result.effectiveBalanceUsd)+' available after pending usage';
   const budget=result.dailyBudget;$('bankr-credits-budget').textContent=budget?dollars(budget.remainingUsd)+' remaining of '+dollars(budget.limitUsd)+' rolling 24-hour budget'+(budget.exceeded?' · budget reached':''):'No daily spending cap reported.';
   $('bankr-credits-payment-state').textContent=(result.history??[]).slice(0,5).map(r=>dollars(Number(r.amountUsd))+' · '+r.status+(r.reference?' · '+r.reference:'')).join('\n');
   if(result.active)showReview(result.active);message(live?'Balance checked for your connected Bankr account.':'Balance checked. Live credit payments remain disabled.');
  }else{showReview(result);if(action==='pay'){clearReview();message(result.status==='confirmed'?'Bankr confirmed the LLM credit purchase. Refresh the balance to see available credit.':'Payment requires reconciliation. Do not purchase again.');window.dispatchEvent(new Event('imortal-transactions-updated'));}else message(result.canPay?'Review the amount and Bankr wallet before biometric approval.':'Review prepared. Live credit payments remain disabled; no funds have moved.');}
 }catch(error){if(current===generation){if(action==='pay'){clearReview();live=false;}message(error.message);}}
 finally{if(current===generation){busy=false;controls();}}
}
function tab(credits){$('bankr-credits-panel').hidden=!credits;$('bankr-membership-panel').hidden=credits;$('bankr-credits-tab').setAttribute('aria-selected',String(credits));$('bankr-membership-tab').setAttribute('aria-selected',String(!credits));if(credits){controls();if(native())void run('status');else message('Connect Bankr in the authenticated native I-Mortal app to view your credit balance. Live payments are disabled in this preview.');}}
$('bankr-membership-tab').addEventListener('click',()=>tab(false));$('bankr-credits-tab').addEventListener('click',()=>tab(true));
for(const [id,action]of [['refresh','status'],['review','review'],['pay','pay']])$('bankr-credits-'+id).addEventListener('click',()=>run(action));
$('bankr-credits-consent').addEventListener('change',controls);$('bankr-credits-amount').addEventListener('input',clearReview);
dialog.addEventListener('close',()=>{generation++;busy=false;clearReview();});
$('bankr-club-open').addEventListener('click',()=>tab(false));
function resetAccountContext(){generation++;busy=false;live=false;clearReview();$('bankr-credits-amount').value='';$('bankr-credits-balance').textContent='—';$('bankr-credits-available').textContent='';$('bankr-credits-budget').textContent='';$('bankr-credits-payment-state').textContent='';message('');if(dialog.open)dialog.close();}
for(const event of ['imortal-account-loaded','imortal-account-access-lost','pagehide'])window.addEventListener(event,resetAccountContext);
const content=document.createElement('div');content.className='wallet-typing-content';content.append(...dialog.childNodes);dialog.append(content);dialog.classList.add('wallet-typing-dialog');
// The same mobile-only numeric pad; desktop retains its physical keyboard.
bindBankrKeyboard({dialog,input:$('bankr-credits-amount'),log:$('bankr-credits-panel'),submitLabel:'Done',pinToBottom:false,emulate:true,forceOnscreen:true,mobileOnly:true});
controls();

window.addEventListener('imortal-bankr-credits-open',()=>{const chat=$('bankr-dialog');if(chat.open)chat.close();if(!dialog.open)$('bankr-club-open').click();$('bankr-credits-tab').click();});

$('bankr-credits-copy-wallet').addEventListener('click',async()=>{if(!review)return;try{await navigator.clipboard.writeText(review.wallet);message('Bankr address copied. In-app funding and payments remain unavailable.');}catch{message('Copy the verified Bankr deposit address from the review above.');}});
$('bankr-credits-fund-wallet').addEventListener('click',()=>{message('In-app funding and credit payments are unavailable until protected device/HSM signing is verified.');});
