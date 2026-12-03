import{setDirection,seriesChange}from'./market-direction.mjs';
import{walletRequest,previewMode as preview,withPreview}from'./wallet-api.mjs';import{getPreferences}from'./wallet-preferences.mjs';import{performanceView}from'./performance-data.mjs';
const $=id=>document.getElementById(id);
let range='1d',lastState=null,activeRequest=null,accountAvailable=true,channel=null;
$('performance-back').href=withPreview('/wallet.html');
function render(){const hidden=getPreferences().hideBalances;setDirection($('performance-pnl'),hidden?null:lastState?.periodPnlUsd);setDirection($('performance-total'),hidden?null:lastState?.periodReturnPercent);setDirection($('performance-line'),hidden?null:seriesChange(lastState?.history,'valueUsd'));for(const[name,key]of [['unrealised','unrealised'],['realized','realized'],['total','totalReturn']]){setDirection($(name+'-value'),hidden?null:lastState?.metrics?.[key+'Usd']);setDirection($(name+'-percent'),hidden?null:lastState?.metrics?.[key+'Percent']);}const view=performanceView(lastState,{hidden:getPreferences().hideBalances});$('performance-pnl').textContent=view.pnl;$('performance-total').textContent=view.percent;
 for(const[field,value]of Object.entries(view.fields)){$(field+'-value').textContent=value.value;$(field+'-percent').textContent=value.percent;}
 $('performance-line').setAttribute('d',view.path);$('chart-empty').textContent=view.chartMessage;$('chart-empty').hidden=!!view.path;
 document.querySelector('.performance-chart svg').setAttribute('aria-label',view.path?'Verified account value history in USD':view.chartMessage);
}
function retire(){
 const request=activeRequest;activeRequest=null;request?.abort();
 lastState=null;render();$('performance-owner').textContent='Your account';
}
function loseAccount(){
 accountAvailable=false;retire();
 $('performance-status').textContent='Account history requires fresh verification.';
}
async function load(){
 retire();
 const period=range==='all'?'All':range.toUpperCase();
 if(preview){$('performance-status').textContent=period+' selected. Account history is not connected.';return;}
 if(!accountAvailable||document.hidden)return;
 const request=new AbortController();activeRequest=request;
 $('performance-status').textContent='Loading '+period+'…';
 try{
  const state=await walletRequest('/auth/web/performance',{range},{signal:request.signal});
  if(activeRequest!==request)return;
  lastState=state;render();$('performance-owner').textContent=state.displayName||'Your account';
  $('performance-status').textContent=state.message;
 }catch(error){if(activeRequest===request)$('performance-status').textContent=error.message;}
 finally{if(activeRequest===request)activeRequest=null;}
}
const rangeButtons=[...document.querySelectorAll('[data-range]')],rangeBar=document.querySelector('.range-buttons');

function selectRange(button){
 const changed=range!==button.dataset.range;range=button.dataset.range;
 for(const item of rangeButtons)item.setAttribute('aria-pressed',String(item===button));
 if(changed)void load();
}
for(const button of rangeButtons){button.addEventListener('click',()=>selectRange(button));button.addEventListener('keydown',event=>{
 const index=rangeButtons.indexOf(button);let next;
 if(event.key==='ArrowRight')next=rangeButtons[(index+1)%rangeButtons.length];
 else if(event.key==='ArrowLeft')next=rangeButtons[(index+rangeButtons.length-1)%rangeButtons.length];
 else if(event.key==='Home')next=rangeButtons[0];else if(event.key==='End')next=rangeButtons.at(-1);else return;
 event.preventDefault();next.focus({preventScroll:true});selectRange(next);
});}
for(const event of ['imortal-account-access-lost','imortal-session-ended'])window.addEventListener(event,loseAccount);
window.addEventListener('pagehide',()=>{
 loseAccount();channel?.close();channel=null;
});
$('performance-more').addEventListener('click',()=>{const open=$('performance-menu').hidden;$('performance-menu').hidden=!open;$('performance-more').setAttribute('aria-expanded',String(open));});document.addEventListener('click',event=>{if(!event.target.closest('#performance-more,#performance-menu')){$('performance-menu').hidden=true;$('performance-more').setAttribute('aria-expanded','false');}});document.addEventListener('keydown',event=>{if(event.key==='Escape'){$('performance-menu').hidden=true;$('performance-more').setAttribute('aria-expanded','false');}});window.addEventListener('imortal-preferences-change',render);
document.addEventListener('visibilitychange',()=>{if(document.hidden)retire();else void load();});
function listenForSignOut(){
 if(preview||channel||!('BroadcastChannel'in window))return;
 const subscription=new window.BroadcastChannel('imortal-account');
 channel=subscription;
 subscription.addEventListener('message',event=>{
  if(channel!==subscription||event.data!=='signed-out')return;
  window.dispatchEvent(new Event('imortal-session-ended'));
  location.replace('/#login');
 });
}
window.addEventListener('pageshow',event=>{
 if(!event.persisted)return;
 accountAvailable=true;listenForSignOut();void load();
});
listenForSignOut();void load();
