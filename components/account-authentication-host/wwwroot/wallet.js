import {bindRouteQuote} from './wallet-route-quote.mjs';
import {bindWalletSell,configuredWalletToken,cryptoSale} from './wallet-sell.mjs';
import{setDirection}from'./market-direction.mjs';
import {bindWalletExecution} from './wallet-execution-ui.js?v=demo-base-native-panel-1';
import './wallet-header-layout.js?v=header-polish-20261015';
import './wallet-typing.js?v=mobile-only-pads-20261015';
import {createEstimateView} from './wallet-estimates.mjs?v=complete-market-data-20261015';
import './wallet-networks.js?v=network-readiness-20261015';
import './wallet-network-readiness.js?v=network-readiness-20261015';
import {canonicalNetwork} from './network-directory.mjs';
import './wallet-send-scanner.js?v=token-logos-send-scan-20261014';
import './wallet-token-logos.js?v=token-logos-send-scan-20261014';
import './wallet-dropdowns.js?v=swap-search-icons-20261014';
import {bindAddressCopy,shortAddress} from './wallet-address-copy.mjs';
import './wallet-coin-detail.js?v=complete-market-data-20261015';
import './wallet-transactions.js?v=bankr-credits-20261015';
import './wallet-market-search.js?v=network-search-fix-20261015';
import './wallet-token-search.js';
import './wallet-funding.js?v=crypto-purchase-20261014';
import {swapTokens,swapLink} from './swap-tokens.mjs';
import './wallet-motion.js?v=fluid-scroll-20261014';
import {walletRequest,previewMode as preview,withPreview} from './wallet-api.mjs';
import {getPreferences} from './wallet-preferences.mjs';
const $=id=>document.getElementById(id);
let accountAddress=null;
const resetAddressCopy=bindAddressCopy($('copy-wallet-address'),$('wallet-address-copy-status'),()=>accountAddress);
function renderAccountAddress(wallet){
 accountAddress=typeof wallet?.address==='string'&&wallet.address.trim()?wallet.address:null;
 $('wallet-account-address').textContent=accountAddress?shortAddress(accountAddress):'Address not provisioned';
 $('wallet-account-address').removeAttribute('title');
 $('copy-wallet-address').disabled=!accountAddress;resetAddressCopy();
}
window.addEventListener('imortal-account-loaded',event=>renderAccountAddress(event.detail));
let ready=false,activeSessionCheck=null,pageActive=true,name='Your account',collection=[],marketSwapUnsupported=false,selectedTransactionToken=null,selectedPayToken=null;
let transactionAction='send';
let saleOutputPending=false;
function estimateAsset(symbol,network){
 const known=defaultToken(symbol,network);if(known)return known;
 const canonical=canonicalNetwork(network);return (symbol==='BTC'&&canonical==='bitcoin'||symbol==='SOL'&&canonical==='solana')?{symbol,network:canonical,address:''}:null;
}
function swapEstimateToken(id){if(saleOutputPending&&id==='buy-token')return null;const option=$(id).selectedOptions[0];if(option?.dataset.estimateToken){try{const token=JSON.parse(option.dataset.estimateToken);return token;}catch{return null;}}return estimateAsset($(id).value,$('swap-network').value);}
const refreshEstimates=createEstimateView(()=>({action:transactionAction,pay:swapEstimateToken('sell-token'),receive:swapEstimateToken('buy-token'),asset:selectedTransactionToken??estimateAsset($('transaction-asset').value,$('transaction-network').value),network:canonicalNetwork($('swap-network').value)}));
function renderBalance(){for(const id of ['balance-amount','balance-symbol','daily-pnl','daily-percent'])setDirection($(id),null);const pref=getPreferences();$('balance-amount').textContent=pref.hideBalances?'••••••':'- - - - - -';$('balance-currency').textContent=pref.currency;const symbol=new Intl.NumberFormat(undefined,{style:'currency',currency:pref.currency}).formatToParts(0).find(item=>item.type==='currency')?.value??pref.currency;$('balance-symbol').textContent=symbol;$('daily-pnl').textContent=pref.hideBalances?'••••••':symbol+'—';$('daily-percent').textContent=pref.hideBalances?'••••':'—%';document.body.classList.toggle('hide-unknown-tokens',pref.hideUnknown);document.body.classList.toggle('hide-reported-activity',pref.hideReported);}
function setView(view){$('inference-navigation').hidden=view!=='inference';$('wallet-home').hidden=view!=='home';$('activity').hidden=view!=='activity';$('inference-account').hidden=view!=='inference';history.replaceState(null,'',location.pathname+location.search+(view==='home'?'':'#'+view));for(const button of document.querySelectorAll('[data-view]'))button.setAttribute('aria-current',button.dataset.view===view?'page':'false');$('nav-menu').hidden=true;$('open-nav-menu').setAttribute('aria-expanded','false');if(view==='inference'){window.dispatchEvent(new Event('imortal-inference-open'));$('inference-title').focus({preventScroll:true});window.scrollTo({top:0,left:0,behavior:'instant'});}if(view==='activity'){$('activity').querySelector('h2').focus();window.dispatchEvent(new Event('imortal-transactions-open'));}}
window.addEventListener('imortal-account-name',event=>{name=event.detail;$('wallet-owner-label').textContent=name;});
async function checkSession(){
 if(preview||!pageActive||activeSessionCheck)return;
 const request=new AbortController();
 activeSessionCheck=request;
 try{
  const wallet=await walletRequest('/auth/web/wallet',{}, {signal:request.signal});
  if(activeSessionCheck!==request)return;
  ready=true;
  name=wallet.displayName||'Your account';
  $('wallet-owner-label').textContent=name;
  $('wallet-status').textContent=wallet.message;
  window.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail:wallet}));
 }catch(error){
  if(activeSessionCheck!==request)return;
  ready=false;
  renderAccountAddress(null);
  $('wallet-status').textContent=error.message;
 }finally{
  if(activeSessionCheck===request)activeSessionCheck=null;
 }
}
function clearSessionCheck(){
 const request=activeSessionCheck;
 activeSessionCheck=null;
 request?.abort();
 ready=false;
 renderAccountAddress(null);
}
$('performance-link').href=withPreview('/performance.html');
const demoBase=preview&&new URLSearchParams(location.search).get('demoWallet')==='base';
if(preview){
 $('view-mode').textContent=demoBase?'Demo account':'Design preview';
 if(demoBase){
  for(const id of ['swap-network','transaction-network']){
   const select=$(id);
   if(!Array.from(select.options).some(option=>option.value==='base'))select.add(new Option('Base','base'));
  }
  $('wallet-owner-label').textContent='Demo Base account';
  $('wallet-status').textContent='Base wallet provisioned in this simulation. No deposits or live transactions.';
  $('wallet-account-address').textContent='Demo wallet · Base';
  $('copy-wallet-address').disabled=true;
  const activityNote=document.createElement('p');
  activityNote.textContent='Simulated activity: Base wallet created. No on-chain transactions.';
  $('activity').querySelector('h2').after(activityNote);
 }else{
  $('wallet-status').textContent='Wallet setup pending. No funds, keys or addresses are created in this view.';
 }
}else void checkSession();
for(const button of document.querySelectorAll('[data-view]'))button.addEventListener('click',()=>{if(button.dataset.view==='home'){for(const dialog of document.querySelectorAll('dialog[open]'))dialog.close();holdingsTab(false);$('token-search-toggle').getAttribute('aria-expanded')==='true'&&$('token-search-toggle').click();}setView(button.dataset.view);});
$('inference-open').addEventListener('click',()=>setView('inference'));
$('swap-focus').addEventListener('click',()=>{saleOutputPending=false;for(const id of ['sell-token','buy-token'])for(const option of $(id).querySelectorAll('[data-market-token]'))option.remove();if(!$('sell-token').value)$('sell-token').value='ETH';if(!$('buy-token').value)$('buy-token').value='USDC';for(const option of document.querySelectorAll('#sell-token option,#buy-token option'))delete option.dataset.estimateToken;$('swap-network').value=demoBase?'base':'ethereum';marketSwapUnsupported=false;$('selected-market-token').hidden=true;updateSwap();$('swap-dialog').showModal();});
for(const button of document.querySelectorAll('[data-close]'))button.addEventListener('click',()=>$(button.dataset.close).close());
for(const button of document.querySelectorAll('[data-action]'))button.addEventListener('click',()=>{
 const action=button.dataset.action;transactionAction=action;selectedTransactionToken=null;selectedPayToken=null;const selected=$('selected-market-token');selected.hidden=true;for(const option of document.querySelectorAll('[data-market-token]'))option.remove();if(action==='swap'||action==='inference')return;if(action==='bot'){$('bot-dialog').showModal();return;}
 const title={buy:'Buy',send:'Send',receive:'Receive',sell:'Sell'}[action];if(!title)return;
 $('transaction-title').textContent=title;$('transaction-amount-field').querySelector('label').textContent=['buy','sell'].includes(action)?'Token amount':'Amount';$('transaction-form').reset();if(demoBase)$('transaction-network').value='base';$('buy-funding').hidden=action!=='buy';window.dispatchEvent(new CustomEvent('imortal-transaction-open',{detail:{action}}));const receive=action==='receive';$('transaction-amount-field').hidden=receive;$('transaction-destination-field').hidden=action!=='send';$('transaction-destination').required=action==='send';$('transaction-amount').required=!receive;$('receive-address').hidden=!receive;
 $('transaction-notice').textContent=({buy:'A funding provider must be connected before you can buy crypto.',sell:'Selling requires a connected exchange or off-ramp and device authorization.',send:'Sending requires a provisioned wallet, fee estimate and device authorization.',receive:'A verified wallet address and receive QR will appear after wallet provisioning.'})[action];$('transaction-dialog').showModal();refreshEstimates();
});
$('transaction-form').addEventListener('submit',event=>event.preventDefault());
for(const id of ['sell-token','buy-token']){const select=$(id),initial=select.value;select.replaceChildren(...swapTokens.map(token=>{const option=document.createElement('option');option.value=token.symbol;option.textContent=token.symbol+' · '+token.name;return option;}));select.value=initial;}
function updateSwap(){refreshEstimates();marketSwapUnsupported=[$('sell-token'),$('buy-token')].some(select=>select.selectedOptions[0]?.dataset.marketToken==='true');const link=$('swap-external');link.hidden=true;link.removeAttribute('href');$('buy-amount').value='—';$('quote-status').textContent=saleOutputPending?'Choose a different receiving token on the same network.':'Estimates update automatically when the verified wallet, supported pair and amount are available. Review fees and approve the exact transaction on your device.';}
$('reverse-tokens').addEventListener('click',()=>{if(saleOutputPending)return;const sell=$('sell-token'),buy=$('buy-token'),input=sell.value,output=buy.value;for(const [from,to]of [[sell,buy],[buy,sell]]){const option=from.selectedOptions[0];if(option?.dataset.marketToken==='true'&&![...to.options].some(item=>item.value===option.value))to.append(option.cloneNode(true));}sell.value=output;buy.value=input;updateSwap();});
$('swap-network').addEventListener('change',updateSwap);
$('sell-amount').addEventListener('input',updateSwap);for(const id of ['sell-token','buy-token'])$(id).addEventListener('change',()=>{marketSwapUnsupported=false;$('selected-market-token').hidden=true;updateSwap();});updateSwap();
function positionWebMenu(){const menu=$('nav-menu');if(menu.hidden||matchMedia('(max-width:650px), (hover:none) and (pointer:coarse)').matches)return;const rect=$('open-nav-menu').getBoundingClientRect();menu.style.position='fixed';menu.style.top=(rect.bottom+8)+'px';menu.style.left=Math.max(8,Math.min(document.documentElement.clientWidth-menu.offsetWidth-8,rect.left))+'px';menu.style.right='auto';}
window.addEventListener('resize',positionWebMenu);document.addEventListener('scroll',positionWebMenu,true);
$('open-nav-menu').addEventListener('click',()=>{const open=$('nav-menu').hidden;$('nav-menu').hidden=!open;$('open-nav-menu').setAttribute('aria-expanded',String(open));positionWebMenu();});
document.addEventListener('click',event=>{if(!event.target.closest('#nav-menu,#open-nav-menu')){$('nav-menu').hidden=true;$('open-nav-menu').setAttribute('aria-expanded','false');}});
document.addEventListener('keydown',event=>{if(event.key==='Escape'){$('nav-menu').hidden=true;$('open-nav-menu').setAttribute('aria-expanded','false');}});
function renderCollection(){const root=$('data-collection-list');root.replaceChildren();if(!collection.length){root.textContent='No registered analytics yet. Open Inference to register an output from your agent.';return;}for(const item of collection){const row=document.createElement('article');row.className='inference-item';const heading=document.createElement('h3');heading.textContent=item.title;const description=document.createElement('p');description.textContent=`${item.market} · ${item.availableLicenses} licenses available`;row.append(heading,description);root.append(row);}}
function holdingsTab(data){$('tokens-tab').setAttribute('aria-selected',String(!data));$('data-tab').setAttribute('aria-selected',String(data));$('tokens-panel').hidden=data;$('data-panel').hidden=!data;if(data){renderCollection();window.dispatchEvent(new Event('imortal-inference-open'));}}
$('tokens-tab').addEventListener('click',()=>holdingsTab(false));$('data-tab').addEventListener('click',()=>holdingsTab(true));
for(const id of ['tokens-tab','data-tab'])$(id).addEventListener('keydown',event=>{if(['ArrowLeft','ArrowRight'].includes(event.key)){event.preventDefault();const data=id==='tokens-tab';holdingsTab(data);$(data?'data-tab':'tokens-tab').focus();}});
window.addEventListener('imortal-inference-error',event=>{$('data-collection-list').textContent=event.detail;});
window.addEventListener('imortal-inference-summary',event=>{collection=event.detail.holdings;renderCollection();});
window.addEventListener('imortal-preferences-change',renderBalance);renderBalance();
document.addEventListener('visibilitychange',()=>{if(!document.hidden)void checkSession();});
window.addEventListener('pagehide',()=>{
 pageActive=false;
 if(!preview)clearSessionCheck();
});
window.addEventListener('pageshow',event=>{
 pageActive=true;
 if(event.persisted)void checkSession();
});
for(const event of ['imortal-account-access-lost','imortal-session-ended']){
 window.addEventListener(event,()=>{
  if(preview)return;
  clearSessionCheck();
  name='Your account';
  $('wallet-owner-label').textContent=name;
  $('wallet-status').textContent='Account access requires verification.';
 });
}
setInterval(()=>{if(ready&&!document.hidden)void checkSession();},60000);
if(!preview&&'BroadcastChannel'in window){
 const channel=new BroadcastChannel('imortal-account');
 channel.addEventListener('message',event=>{
  if(event.data!=='signed-out')return;
  window.dispatchEvent(new CustomEvent('imortal-account-access-lost',{detail:{code:'ACCOUNT_CONTEXT_CHANGED'}}));
  $('wallet-status').textContent='Checking account access…';
  void checkSession();
 });
}
document.addEventListener('DOMContentLoaded',()=>{const view=location.hash.slice(1);setView(['inference','activity'].includes(view)?view:'home');});


function tokenSummary(token){return token.name+' · '+token.symbol+' · '+token.network+(token.address?' · '+token.address:' · Contract not published');}
function setTransactionToken(token){
 selectedTransactionToken=token;const summary=$('selected-market-token');summary.textContent=tokenSummary(token);summary.hidden=false;$('transaction-dialog').prepend(summary);
 const asset=$('transaction-asset');for(const option of asset.querySelectorAll('[data-market-token]'))option.remove();const option=document.createElement('option');option.value='market-selected';option.textContent=token.name+' · '+token.symbol;option.dataset.marketToken='true';if(token.icon)option.dataset.tokenIcon=token.icon;asset.append(option);asset.value=option.value;
 const network=$('transaction-network'),entry=document.createElement('option');entry.value=token.network;entry.textContent=token.network==='unknown'?'Network not published':token.network;network.replaceChildren(entry);
 $('transaction-notice').textContent='Selected '+tokenSummary(token)+'. A supported provider and verified device wallet are required.';refreshEstimates();
}
function setSwapToken(side,token){
 const select=$(side==='swap-out'?'buy-token':'sell-token');
 const network=$('swap-network');const networkOption=[...network.options].find(option=>canonicalNetwork(option.value)===canonicalNetwork(token.network));if(networkOption)network.value=networkOption.value;for(const option of select.querySelectorAll('[data-market-token]'))option.remove();
 const known=token.network==='eth'&&swapTokens.find(item=>item.address==='ETH'?token.symbol==='ETH'&&!token.address:item.address.toLowerCase()===token.address?.toLowerCase());
 if(known){select.value=known.symbol;const option=Array.from(select.options).find(item=>item.value===known.symbol);option.dataset.estimateToken=JSON.stringify(token);if(token.icon)option.dataset.tokenIcon=token.icon;}
 else{const option=document.createElement('option');option.value='market:'+JSON.stringify([token.source,token.network,token.address||token.url]);option.textContent=token.name+' · '+token.symbol+' · '+token.network;option.title=tokenSummary(token);option.dataset.marketToken='true';option.dataset.estimateToken=JSON.stringify(token);if(token.icon)option.dataset.tokenIcon=token.icon;select.append(option);select.value=option.value;}
 const summary=$('selected-market-token');summary.textContent=tokenSummary(token);summary.hidden=false;$('swap-dialog').prepend(summary);updateSwap();
}
for(const button of document.querySelectorAll('[data-token-picker]'))button.addEventListener('click',()=>window.dispatchEvent(new CustomEvent('imortal-token-picker-open',{detail:{target:button.dataset.tokenPicker}})));
window.addEventListener('imortal-token-picked',event=>{
 const {target,token}=event.detail??{};if(!token)return;
 if(target==='transaction')setTransactionToken(token);
 else if(target==='swap-in'||target==='swap-out'){
  if(saleOutputPending){
   if(target!=='swap-out')return;
   try{cryptoSale(swapEstimateToken('sell-token'),$('sell-amount').value,token);}
   catch{$('quote-status').textContent='Choose a different receiving token on the same network and enter a valid amount.';return;}
   saleOutputPending=false;
  }
  setSwapToken(target,token);
 }
 else if(target==='crypto-pay'){
  selectedPayToken=token;const select=$('buy-crypto-asset');for(const option of select.querySelectorAll('[data-market-token]'))option.remove();const option=document.createElement('option');option.value='market-selected';option.textContent=tokenSummary(token);option.dataset.marketToken='true';if(token.icon)option.dataset.tokenIcon=token.icon;select.append(option);select.value=option.value;
 }
});
window.addEventListener('imortal-market-token-action',event=>{
 const {action,token}=event.detail??{};if(!['buy','swap','sell','send','receive'].includes(action)||!token)return;$('search-dialog').close();
 if(action==='swap'){$('swap-focus').click();setSwapToken('swap-in',token);}
 else{document.querySelector('[data-action="'+action+'"]').click();setTransactionToken(token);}
});
$('transaction-asset').addEventListener('change',()=>{selectedTransactionToken=null;$('selected-market-token').hidden=true;});
$('transaction-network').addEventListener('change',()=>{selectedTransactionToken=null;$('selected-market-token').hidden=true;});
$('buy-crypto-asset').addEventListener('change',()=>{selectedPayToken=null;});
function defaultToken(symbol,network){const canonical=canonicalNetwork(network);const configured=configuredWalletToken(symbol,canonical);if(configured)return configured;const known=canonical==='eth'&&swapTokens.find(item=>item.symbol===symbol);return known?{source:'configured',name:known.name,symbol:known.symbol,network:'eth',address:known.address==='ETH'?'':known.address,decimals:known.decimals}:null;}
$('buy-crypto-continue').addEventListener('click',()=>{
 const target=selectedTransactionToken??defaultToken($('transaction-asset').value,$('transaction-network').value);
 const pay=selectedPayToken??defaultToken($('buy-crypto-asset').value,target?.network);
 if(!target||!pay){$('transaction-notice').textContent='Choose both tokens from the catalog so their networks and contracts are identified.';return;}
 if(target.network==='unknown'||pay.network!==target.network){$('transaction-notice').textContent='Choose payment and purchase tokens on the same verified network.';return;}
 $('transaction-dialog').close();$('swap-focus').click();setSwapToken('swap-in',pay);setSwapToken('swap-out',target);
});



// Reuse the native one-transaction approval path; never sign from browser state.
const swapVenue=document.createElement('select');swapVenue.id='swap-venue';swapVenue.setAttribute('aria-label','Swap venue');
for(const [id,name] of [['uniswap','Uniswap'],['pancakeswap','PancakeSwap'],['aerodrome','Aerodrome'],['curve','Curve'],['jupiter','Jupiter']]){const option=document.createElement('option');option.value=id;option.textContent=name;swapVenue.append(option);}
$('swap-prepare').before(swapVenue);
bindWalletExecution({getAction:()=>transactionAction,
 getSend:()=>({action:'send',network:$('transaction-network').value,token:selectedTransactionToken??estimateAsset($('transaction-asset').value,$('transaction-network').value),amount:$('transaction-amount').value,recipient:$('transaction-destination').value.trim()}),
 getSwap:()=>({action:'swap',network:$('swap-network').value,token:swapEstimateToken('sell-token'),output:swapEstimateToken('buy-token'),amount:$('sell-amount').value,exchangeId:swapVenue.value})
});

// Crypto sales reuse the same protected one-shot swap review, without agent fees.
bindWalletSell({getToken:()=>selectedTransactionToken??estimateAsset($('transaction-asset').value,$('transaction-network').value),getAmount:()=>$('transaction-amount').value,openSwap:(sale,options={})=>{
 $('transaction-dialog').close();$('swap-focus').click();setSwapToken('swap-in',sale.token);
 saleOutputPending=options.chooseOutput===true;
 if(saleOutputPending)$('buy-token').selectedIndex=-1;
 else setSwapToken('swap-out',sale.output);
 $('sell-amount').value=sale.amount;swapVenue.value=sale.exchangeId;
 $('sell-amount').dispatchEvent(new Event('input',{bubbles:true}));
 if(saleOutputPending)window.dispatchEvent(new CustomEvent('imortal-token-picker-open',{detail:{target:'swap-out'}}));
}});

bindRouteQuote({getSelection:()=>({network:$('swap-network').value,token:swapEstimateToken('sell-token'),output:swapEstimateToken('buy-token'),amount:$('sell-amount').value,exchangeId:swapVenue.value}),request:walletRequest,preview});
