import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';
import {previewMode} from './wallet-api.mjs';
const $=id=>document.getElementById(id),dialog=$('bankr-club-dialog');
let epoch=0,busy=false,timer,reviewTimer,checkout=null,review=null;
const native=()=>!previewMode&&hasNativeTradingTransport(window);
const status=text=>$('bankr-club-status').textContent=text;
function controls(){for(const id of ['bankr-club-refresh','bankr-club-quote','bankr-club-plan','bankr-club-prepare','bankr-club-fund','bankr-club-check','bankr-club-review','bankr-club-pay','bankr-club-cancel','bankr-club-payment-consent'])$(id).disabled=busy||!native();$('bankr-club-prepare').disabled=busy||!native()||!!checkout&&!['confirmed','cancelled'].includes(checkout.status);$('bankr-club-plan').disabled=busy||!native()||!!checkout&&!['confirmed','cancelled'].includes(checkout.status);for(const id of ['bankr-club-fund','bankr-club-pay','bankr-club-payment-consent'])$(id).disabled=true;}
function clearQuote(){clearInterval(timer);$('bankr-club-quote-countdown').textContent='';$('bankr-club-quote-value').textContent='Request a current BNKR quote for your chosen plan.';}
function renderQuote(result){
 clearQuote();const remaining=result?.expiresAt-Date.now();
 if(!Number.isFinite(remaining)||remaining<=0||remaining>360000||result.plan!==$('bankr-club-plan').value||typeof result.amount!=='string'||!/^\d{1,40}(?:\.\d{1,18})?$/.test(result.amount)||!Number.isFinite(result.usdPrice)||result.usdPrice<=0)throw Error('This quote is unavailable or expired. Refresh the live quote.');
 $('bankr-club-quote-value').textContent=`${result.amount} BNKR · ${new Intl.NumberFormat(undefined,{style:'currency',currency:'USD'}).format(result.usdPrice)} · ${result.plan}. Quoted by Bankr${Number.isFinite(result.quotedAt)?' at '+new Date(result.quotedAt).toLocaleTimeString():''}.`;
 function countdown(){const seconds=Math.max(0,Math.ceil((result.expiresAt-Date.now())/1000));if(!seconds){clearQuote();$('bankr-club-quote-value').textContent='Quote expired. Refresh the live quote before proceeding.';return;}$('bankr-club-quote-countdown').textContent=`Quote expires in ${Math.floor(seconds/60)}:${String(seconds%60).padStart(2,'0')}`;}
 countdown();timer=setInterval(countdown,1000);
}
async function read(quote){
 if(busy||!native())return;busy=true;const current=++epoch;controls();if(quote){review=null;clearTimeout(reviewTimer);renderCheckout();clearQuote();}status(quote?'Requesting BNKR quote…':'Checking membership…');
 try{
  const result=await nativeTradingRequest(quote?'bankr-club-quote':'bankr-club-status',quote?{plan:$('bankr-club-plan').value}:{});
  if(current!==epoch)return;
  if(quote){
   renderQuote(result);
   status('Quote only. No funds moved and no subscription was activated.');
  }else{
   $('bankr-club-membership').textContent=result.hasMembership?`Member${result.plan?' · '+result.plan:''} · ${result.autoRenew?'auto-renew enabled':'auto-renew disabled'}`:'Not a Club member';
   status('Membership checked for your connected Bankr account.');
  }
 }catch(error){if(current===epoch)status(error.message);}finally{if(current===epoch){busy=false;controls();}}
}
$('bankr-club-open').addEventListener('click',()=>{epoch++;busy=false;checkout=null;review=null;renderCheckout();clearQuote();$('bankr-club-payment-consent').checked=false;$('bankr-club-membership').textContent='Not checked';dialog.showModal();controls();if(native()){void restore();}else status('Open the authenticated native I-Mortal app and connect Bankr to check membership or request a quote.');});
$('bankr-club-close').addEventListener('click',()=>dialog.close());
$('bankr-club-refresh').addEventListener('click',()=>read(false));
$('bankr-club-quote').addEventListener('click',()=>read(true));
$('bankr-club-plan').addEventListener('change',()=>{epoch++;busy=false;review=null;clearTimeout(reviewTimer);clearQuote();controls();if(native())void read(true);});
dialog.addEventListener('close',()=>{epoch++;busy=false;review=null;clearTimeout(reviewTimer);clearQuote();});
function resetAccountContext(){epoch++;busy=false;checkout=null;review=null;clearTimeout(reviewTimer);renderCheckout();clearQuote();$('bankr-club-membership').textContent='Not checked';status('');$('bankr-club-payment-consent').checked=false;if(dialog.open)dialog.close();}
for(const event of ['imortal-account-loaded','imortal-account-access-lost','pagehide'])window.addEventListener(event,resetAccountContext);
controls();

function renderCheckout(){
 const state=checkout?.status;
 $('bankr-club-fund').hidden=state!=='prepared';$('bankr-club-check').hidden=state!=='funding-pending';$('bankr-club-review').hidden=state!=='funded';$('bankr-club-pay').hidden=!review;
 $('bankr-club-cancel').hidden=!['prepared','not-submitted'].includes(state);
 $('bankr-club-purchase-summary').hidden=!review;$('bankr-club-purchase-summary').textContent=review?.summary??'';
 $('bankr-club-checkout-details').textContent=checkout?`${checkout.plan} · ${checkout.amount} BNKR · ${checkout.status}. Bankr wallet: ${checkout.bankrWallet}.${checkout.fundingReference?' Funding transaction: '+checkout.fundingReference:''}${state==='prepared'?' '+checkout.fundingSummary:''}${['funding','purchasing','uncertain'].includes(state)?' This attempt requires reconciliation. Do not fund or pay again.':''}`:'';
 if(checkout)$('bankr-club-plan').value=checkout.plan;if(state==='confirmed')$('bankr-club-membership').textContent='Member · '+checkout.plan+' · Bankr confirmed';
 controls();
}
async function restore(){await read(false);if(!dialog.open||!native())return;await checkoutAction('status');if(dialog.open&&native())await read(true);}
async function checkoutAction(action){
 if(['fund','pay'].includes(action)){status('In-app subscription funding and payments are unavailable until protected device/HSM signing is verified.');return;}
 if(busy||!native())return;
 if(['fund','pay'].includes(action)&&!$('bankr-club-payment-consent').checked){status('Review and accept the wallet-transfer and recurring-membership notice first.');return;}
 const current=++epoch;busy=true;controls();status(['fund','pay'].includes(action)?'Review the exact operation in the native biometric prompt…':'Checking membership checkout…');
 try{
  const payload=action==='prepare'?{plan:$('bankr-club-plan').value}:action==='status'?(checkout?{checkoutId:checkout.checkoutId}:{}):{checkoutId:checkout.checkoutId,...(action==='pay'?{reviewId:review.reviewId,consent:true}:{})};
  const result=await nativeTradingRequest('bankr-club-checkout-'+action,payload);if(current!==epoch)return;
  clearTimeout(reviewTimer);
  if(action==='review'){if(!Number.isFinite(result.expiresAt)||result.expiresAt<=Date.now()||result.expiresAt>Date.now()+60000)throw Error('Purchase review expired. Request a new membership review.');review=result;if(result.quote)renderQuote(result.quote);reviewTimer=setTimeout(()=>{review=null;renderCheckout();status('Purchase review expired. Review the current membership quote again before approval.');},Math.max(0,result.expiresAt-Date.now()));status('Review only. In-app subscription funding and payments remain unavailable.');}
  else {review=null;checkout=action==='status'?result.checkout:result;if(checkout?.status==='cancelled')checkout=null;if(action==='prepare'&&checkout?.quote)renderQuote(checkout.quote);status(checkout?.status==='confirmed'?'Bankr confirmed your Club membership. Gateway credits remain separate.':checkout?.status==='funding-pending'?'BNKR funding submitted. Check confirmation before purchasing.':checkout?.status==='funded'?'Funding confirmed. Review the membership purchase next.':checkout?'Checkout status: '+checkout.status:'No active checkout. Prepare one to review funding.');}
  if(['fund','pay'].includes(action))window.dispatchEvent(new CustomEvent('imortal-transactions-updated'));
 }catch(error){if(current===epoch){review=null;clearTimeout(reviewTimer);const failure=error.message;if(checkout&&['fund','pay'].includes(action)){try{const latest=await nativeTradingRequest('bankr-club-checkout-status',{checkoutId:checkout.checkoutId});if(current===epoch)checkout=latest.checkout;}catch{}}if(current===epoch)status(failure);}}
 finally{if(current===epoch){busy=false;renderCheckout();}}
}
for(const [id,action]of [['prepare','prepare'],['fund','fund'],['check','status'],['review','review'],['pay','pay'],['cancel','cancel']])$('bankr-club-'+id).addEventListener('click',()=>checkoutAction(action));
