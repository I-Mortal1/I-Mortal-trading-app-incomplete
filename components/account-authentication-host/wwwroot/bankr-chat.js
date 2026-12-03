import {createBankrAccessNotice} from './bankr-access-notice.mjs?v=bankr-access-notices-20261015';
import {bindBankrKeyboard} from './bankr-keyboard.mjs?v=mobile-only-pads-20261015';
import {parseChatCommand,safeChatMessage,validateConnectedAgentPlan,validateChatTransaction} from './bankr-chat-intents.mjs';
import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';
import {describeAgentStop,stopAgentConnections} from './agent-trade-stop.mjs';
import {previewMode} from './wallet-api.mjs';
import {exchangeProviderSelection as providers} from './exchange-connection-routes.mjs';
const $=id=>document.getElementById(id),dialog=$('bankr-dialog');
bindBankrKeyboard({dialog,input:$('bankr-message'),log:$('bankr-messages'),emulate:true,forceOnscreen:true,mobileOnly:true});
let proposal=null,prepared=null,busy=false,generation=0;
let pendingAgentStops=0,accountContextEpoch=0;
window.addEventListener('imortal-agent-stop-started',()=>{pendingAgentStops++;});
window.addEventListener('imortal-agent-stop-finished',()=>{pendingAgentStops=Math.max(0,pendingAgentStops-1);});
const native=()=>!previewMode&&hasNativeTradingTransport(window);
function reply(text,role='assistant'){
 const item=document.createElement('article');item.className='bankr-message bankr-message-'+role;
 const author=document.createElement('small');author.className='bankr-message-author';author.textContent=role==='user'?'You':'BNKR · I-Mortal';
 const content=document.createElement('div');content.textContent=text;item.append(author,content);
 const log=$('bankr-messages');log.append(item);while(log.children.length>60)log.firstElementChild.remove();log.scrollTop=log.scrollHeight;
}
const accessNotice=createBankrAccessNotice({dialog,onChange:()=>controls(),openClub:()=>{dialog.close();$('bankr-club-open').click();}});
function controls(){ $('bankr-clear').disabled=busy;$('bankr-send').disabled=busy||accessNotice.blocked();$('bankr-message').disabled=busy;$('bankr-confirm').disabled=busy||!native();$('bankr-typing').hidden=!busy; }
function clearProposal(){proposal=null;prepared=null;$('bankr-review').hidden=true;}
function limitSummary(plan){const limits=plan.limits;if(!limits)return '';const [base,quote]=plan.market.split('/');return limits.maxInputUnits!==undefined?'Per trade: '+limits.maxInputUnits+' token base units · Total: '+limits.maxTotalInputUnits+' token base units · Slippage: '+(limits.maxSlippageBps/100)+'%':'Per trade: '+limits.maxNotional+' '+quote+' · Total: '+limits.maxTotalNotional+' '+quote+(limits.maxAmount?' · Quantity: '+limits.maxAmount+' '+base:'');}
function review(value){
 const {kind,...plan}=value;
 proposal=kind==='transaction'?{kind,...validateChatTransaction(plan,providers)}:{kind:'agent',...validateConnectedAgentPlan(plan,providers)};
 prepared=null;
 $('bankr-review-text').textContent=kind==='transaction'?plan.action.toUpperCase()+' · '+plan.amount+' · '+plan.asset+' · '+plan.network+(plan.recipient?' → '+plan.recipient:''):(plan.action==='start'?'Start':'Stop')+' '+plan.mode.toUpperCase()+' trading · '+providers.find(p=>p.id===plan.exchangeId).name+' · '+plan.network+(plan.tradeExpiry?' · '+plan.tradeExpiry+' · '+plan.market+' · Limits: '+JSON.stringify(plan.limits):'');
 $('bankr-review-note').textContent=kind==='transaction'?'Review the native quote, fees and destination. This individual transaction requires fresh Face ID or strong biometric approval.':'Uses your existing 1Claw signer and exchange connection. Duration, pair and limits must match your native-approved session. Only its remaining approved time is available; chat cannot extend it. Connecting an account does not start trading.';
 $('bankr-confirm').textContent=kind==='transaction'?'Review transaction':plan.action==='start'?'Start connected agent':'Stop & revoke trading';$('bankr-review').hidden=false;controls();
}
function evidence(rows){
 for(const item of (rows??[]).slice(0,8)){
  const d=item.data;if(!d||d.available===false)continue;let text='';
  if(item.tool==='account_data')text=[d.section==='pnl'?'PnL':'Account',d.total!==undefined?'Total: '+d.total+' '+(d.currency??''):'',d.realized!==undefined?'Realized: '+d.realized:'',d.unrealized!==undefined?'Unrealized: '+d.unrealized:'',d.totalValue!==undefined?'Value: '+d.totalValue:''].filter(Boolean).join(' · ');
  if(item.tool==='market_search')text=(d.listings??[]).slice(0,5).map(t=>t.symbol+' · '+t.network+' · '+(t.priceUsd==null?'Price unavailable':'$'+t.priceUsd)).join('\n');
  if(item.tool==='market_history')text='Volatility: '+(d.sampleReturnVolatilityPct==null?'Unavailable':Number(d.sampleReturnVolatilityPct).toFixed(2)+'% per observation')+' · '+d.observations+' observations · Not annualized';
  if(item.tool==='trade_status')text='Order '+d.id+' · '+d.status+' · Filled '+(d.filled??'unavailable');
  if(text)reply(text+(d.source?'\nSource: '+d.source:'')+(d.observedAt?' · '+new Date(d.observedAt).toLocaleString():''),'data');
 }
}
$('bnkr-open').addEventListener('click',()=>{dialog.showModal();accessNotice.refresh();$('bankr-message').focus();});
$('bankr-close').addEventListener('click',()=>dialog.close());
$('bankr-cancel').addEventListener('click',clearProposal);
$('bankr-clear').addEventListener('click',async()=>{if(busy)return;const epoch=++generation;busy=true;controls();try{if(native())await nativeTradingRequest('bankr-chat-clear',{});if(epoch!==generation)return;$('bankr-messages').replaceChildren();clearProposal();reply('New conversation. What would you like to do?');}catch(error){if(epoch===generation)reply(error.message);}finally{if(epoch===generation){busy=false;controls();}}});
$('bankr-message').addEventListener('keydown',event=>{if(event.key==='Enter'&&!event.shiftKey&&!event.isComposing){event.preventDefault();$('bankr-form').requestSubmit();}});
$('bankr-form').addEventListener('submit',async event=>{
 event.preventDefault();if(busy||accessNotice.blocked())return;clearProposal();const epoch=++generation;
 try{
  const message=safeChatMessage($('bankr-message').value);reply(message,'user');$('bankr-message').value='';busy=true;controls();
  if(!native()){
   const plan=parseChatCommand(message,providers);
   if(plan&&plan.action!=='status')review({kind:'agent',...plan});
   reply('Live BNKR answers require your authenticated native I-Mortal app and configured Bankr AI access. This preview cannot read your account, sign or submit transactions.');return;
  }
  const result=await nativeTradingRequest('bankr-chat',{message});if(epoch!==generation)return;if(accessNotice.show(result?.access)){$('bankr-message').value=message;$('bankr-message').blur();return;}
  evidence(result.evidence);
  if(typeof result.reply==='string'&&result.reply.trim())reply(result.reply);
  else reply('A conversational Bankr model has not been configured for this native app.');
  if(result.proposal){const value=result.proposal.kind?result.proposal:{kind:'agent',...result.proposal};review(value);}
 }catch(error){if(epoch===generation)reply(error.message==='CHAT_SECRET_REJECTED'?'Keep API keys and recovery secrets out of chat.':error.message==='CHAT_MESSAGE_INVALID'?'Enter a message up to 2,000 characters.':error.message);}
 finally{if(epoch===generation){busy=false;controls();}}
});
$('bankr-confirm').addEventListener('click',async()=>{
 if(busy||!proposal||!native())return;
 const plan=proposal;
 if(plan.kind==='agent'&&plan.action==='start'&&pendingAgentStops>0){
  reply('Wait for Stop Active Trade to finish before starting an agent.');
  return;
 }
 const epoch=++generation;busy=true;controls();
 try{
  if(plan.kind==='transaction'){
   if(!prepared){
    const {kind,...intent}=plan;const result=await nativeTradingRequest('chat-transaction-prepare',{intent});if(epoch!==generation)return;
    if(!result?.requestId||result.requiresFreshBiometric!==true||result.submitted!==false)throw Error('Native transaction review is unavailable.');
    prepared=result;$('bankr-review-text').textContent=result.summary;$('bankr-review-note').textContent='Approve this exact manual transaction with fresh Face ID / biometrics. It uses the separate protected manual signing path.';$('bankr-confirm').textContent='Verify with Face ID / biometrics';return;
   }
   const result=await nativeTradingRequest('chat-transaction-execute',{requestId:prepared.requestId});if(epoch!==generation)return;
   clearProposal();if(result?.submitted!==true)throw Error('Transaction submission was not confirmed. Check history before retrying.');
   reply('Transaction '+result.status+'. Reference: '+result.reference);window.dispatchEvent(new Event('imortal-transactions-updated'));return;
  }
  if(plan.action==='stop'){
   const account=accountContextEpoch;
   window.dispatchEvent(new Event('imortal-agent-stop-started'));
   try{
    const connections=await nativeTradingRequest(plan.mode==='paper'?'status':'agent-stoppable-connections',{});
    if(account!==accountContextEpoch)return;
    const result=await stopAgentConnections(nativeTradingRequest,connections,
     c=>c.exchangeId===plan.exchangeId&&c.network===plan.network&&c.mode===plan.mode);
    if(epoch!==generation||account!==accountContextEpoch)return;
    clearProposal();reply(describeAgentStop(result));
    return;
   }finally{window.dispatchEvent(new Event('imortal-agent-stop-finished'));}
  }
  const {kind,...selection}=plan;
  // Deliberately no connect/onboard call: this route can only use a pre-existing grant.
  const result=await nativeTradingRequest('chat-agent-start',{selection});if(epoch!==generation)return;clearProposal();
  if(result?.started!==true||result.mode!==plan.mode)throw Error('Agent start not confirmed. Check native status before retrying.');
  window.dispatchEvent(new Event('imortal-agent-trade-updated'));
  reply(plan.mode.toUpperCase()+' agent started on '+plan.exchangeId+' under its existing permissions'+(Number.isSafeInteger(result.expiresAt)&&result.expiresAt>0&&result.expiresAt<=8640000000000000?' until '+new Date(result.expiresAt).toISOString():'')+'.');
 }catch(error){if(epoch===generation){clearProposal();reply(error.message);}}
 finally{if(epoch===generation){busy=false;controls();}}
});
dialog.addEventListener('close',()=>{generation++;busy=false;clearProposal();controls();});
function resetAccountChat(){accessNotice.reset();generation++;accountContextEpoch++;busy=false;clearProposal();$('bankr-messages').replaceChildren();$('bankr-message').value='';controls();}
window.addEventListener('imortal-account-loaded',resetAccountChat);
window.addEventListener('imortal-account-access-lost',()=>{resetAccountChat();if(dialog.open)dialog.close();});
window.addEventListener('imortal-session-ended',resetAccountChat);
window.addEventListener('pagehide',resetAccountChat);
reply('Ask about your trades, PnL, market prices or volatility. Request a swap, sell or send for biometric review, or manage an already-connected trading agent.'+(!native()?' Preview mode: no account access or trading.':''));
controls();
