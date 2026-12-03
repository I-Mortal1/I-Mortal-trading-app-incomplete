import {tradingPairChoices,discoverTradingPairs} from './trading-pair-selection.mjs';
import {parsePayment} from './payment-code.mjs?v=account-qr-20261014';
import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';
import {describeAgentStop,stopAgentConnections} from './agent-trade-stop.mjs';
import {validTradeExpiry} from './trade-expiry.mjs';
import {tradeFeePolicy} from './trade-fee-policy.mjs';
import {exchangeConnectionKind,exchangeConnectionChoices,exchangeConnectionLabel,exchangeDocumentationUrl,exchangeProviderSelection,exchangeSetupGuidance,existingCexLinkSetup} from './exchange-connection-routes.mjs';
import {PaperAccount,PaperOrderInputError} from './paper-trading.mjs';
import { classifyExchangeCode, parseExchangeSetup, drawExchangeSetup } from './exchange-code.mjs';
const $ = id => document.getElementById(id);
const dialog = $('exchange-dialog'), video = $('exchange-camera');
function showNativeConnectionFailure() {
 status(hasNativeTradingTransport(window)
  ? 'The native app did not confirm a live exchange connection.'
  : 'Open the native I-Mortal app to authorize an exchange connection.');
}

$('exchange-agent-stop').addEventListener('click',async event=>{
 const button=event.currentTarget;
 if(!dialog.open||button.disabled)return;
 const context=accountContextEpoch;
 button.disabled=true;
 window.dispatchEvent(new Event('imortal-agent-stop-started'));
 try{
  const connections=await nativeTradingRequest('agent-stoppable-connections',{});
  // Closing the selector must not cancel a stop already requested for this account.
  if(context!==accountContextEpoch)return;
  const result=await stopAgentConnections(nativeTradingRequest,connections,c=>c.mode==='live');
  if(context===accountContextEpoch&&dialog.open)status(describeAgentStop(result));
 }catch{
  if(context===accountContextEpoch&&dialog.open)
   status('The app could not confirm that active trading stopped. Check the connection status before restarting.');
 }
 finally{button.disabled=false;window.dispatchEvent(new Event('imortal-agent-stop-finished'));}
});
const canvas = document.createElement('canvas');
let stream = null, epoch = 0, timer = null;
const paperAccounts=new Map();let nativePaper=null;
let pairRows=[],pairCursor=null,pairGeneration=0;
const providers = exchangeProviderSelection;
let category = 'cex', selectionEpoch = 0, accountContextEpoch = 0;
let pendingCexLink = null;
let linkStatusTimer;
let activeStopRequests = 0;
window.addEventListener('imortal-agent-stop-started',()=>{activeStopRequests++;});
window.addEventListener('imortal-agent-stop-finished',()=>{activeStopRequests=Math.max(0,activeStopRequests-1);});
const preview = new URLSearchParams(location.search).get('preview') === '1';
const status = message => { $('exchange-scan-status').textContent = message; };
function stop() {
  epoch++;
  clearTimeout(timer);
  stream?.getTracks().forEach(track => track.stop());
  stream = null; video.srcObject = null; video.hidden = true;
  canvas.width = canvas.height = 1;
  $('exchange-start').disabled = false; $('exchange-stop').disabled = true;
}
export function inspect(value) {
  try {const payment=parsePayment(value);stop();dialog.close();window.dispatchEvent(new CustomEvent('imortal-payment-scan',{detail:JSON.stringify(payment)}));return;}catch { }

  try {
    const setup = parseExchangeSetup(value);
    const provider = providers.find(item => item.id === setup.exchangeId);
    if (!provider) throw new Error('Unknown exchange.');
    stop(); 
    category = exchangeConnectionKind(provider); $('exchange-selection').hidden=false; populate(provider.id);
    status(`${provider.name} setup selected. This QR grants no account access or trading permission.`);
    return;
  } catch { /* Other QR formats remain non-authorizing candidates. */ }
  const kind = classifyExchangeCode(value);
  stop();
  // Do not log, retain, navigate to, or send scanned pairing secrets to a server.
  
  status(kind === 'deposit' ? 'Deposit address detected. This does not connect an exchange or authorize trading. Network and destination verification are still required.' : kind === 'walletconnect' ? 'WalletConnect v2 format detected. No session has been paired. A verified DEX session and device-authorized permissions are still required.' : 'Unsupported code. CEX connections require an exchange-specific API/OAuth integration; deposit QR codes cannot grant trading access.');
}
function decode(source, width, height) {
  if (!width || !height || typeof window.jsQR !== 'function') return null;
  const scale = Math.min(1, 1280 / Math.max(width, height));
  canvas.width = Math.max(1, Math.round(width * scale)); canvas.height = Math.max(1, Math.round(height * scale));
  const context = canvas.getContext('2d', { willReadFrequently: true });
  context.drawImage(source, 0, 0, canvas.width, canvas.height);
  const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
  return window.jsQR(pixels.data, pixels.width, pixels.height)?.data;
}
$('connect-exchange').addEventListener('click', () => { $('exchange-selection').hidden=true;$('exchange-link-account').hidden=true;$('exchange-link-note').hidden=true;$('exchange-authorize').hidden=true;for(const button of document.querySelectorAll('[data-exchange-kind]'))button.setAttribute('aria-pressed','false');status('Choose CEX or DEX to select a venue and paper or live trading.'); dialog.showModal(); });
$('exchange-close').addEventListener('click', () => dialog.close());
dialog.addEventListener('close', () => { pairGeneration++;selectionEpoch++;clearTimeout(linkStatusTimer);$('exchange-linked-connections').replaceChildren();stop(); });
function resetExchangeAccountContext(){
 accountContextEpoch++;
 selectionEpoch++;
 pairGeneration++;
 clearTimeout(linkStatusTimer);
 pendingCexLink=null;
 nativePaper=null;
 paperAccounts.clear();
 pairRows=[];
 pairCursor=null;
 $('exchange-linked-connections').replaceChildren();
 $('exchange-paper-summary').textContent='';
 $('exchange-paper-result').textContent='';
 $('exchange-paper-form').reset();
 if(dialog.open)dialog.close();
 stop();
}
for(const event of ['imortal-account-loaded','imortal-account-access-lost','imortal-session-ended','pagehide']){
 window.addEventListener(event,resetExchangeAccountContext);
}
$('exchange-stop').addEventListener('click', stop);
$('exchange-start').addEventListener('click', async () => {
  stop(); const requestEpoch = epoch;
  $('exchange-start').disabled = true;
  $('exchange-stop').disabled = false;
  status('Requesting camera access. Allow Camera in your browser’s permission prompt.');
  try {
    if (!window.isSecureContext) throw Object.assign(new Error(), { name: 'InsecureContextError' });
    if (!navigator.mediaDevices?.getUserMedia) throw Object.assign(new Error(), { name: 'UnsupportedCameraError' });
    const policy = document.permissionsPolicy ?? document.featurePolicy;
    if (policy?.allowsFeature && !policy.allowsFeature('camera')) throw Object.assign(new Error(), { name: 'CameraPolicyError' });
    const mobile = window.matchMedia('(pointer: coarse)').matches;
    const obtained = await navigator.mediaDevices.getUserMedia({ video: mobile ? { facingMode: { ideal: 'environment' } } : true, audio: false });
    if (requestEpoch !== epoch || !dialog.open) { obtained.getTracks().forEach(track => track.stop()); return; }
    stream = obtained; video.srcObject = stream; video.hidden = false;
    await video.play();
    if (requestEpoch !== epoch || !dialog.open) return;
    $('exchange-stop').disabled = false; status('Camera is active. Point it at a QR code.');
    video.scrollIntoView({ block: 'nearest' });
    const scan = () => {
      if (requestEpoch !== epoch || !dialog.open) return;
      try { const value = decode(video, video.videoWidth, video.videoHeight); if (value) { inspect(value); return; } }
      catch { stop(); status('Camera image could not be decoded. Restart the camera and try again.'); return; }
      timer = setTimeout(scan, 250);
    };
    scan();
  } catch (error) {
    if (requestEpoch !== epoch) return;
    stop();
    const messages = {
      InsecureContextError: 'Camera access requires a secure page. Open the HTTPS localhost link directly in your browser; check the development certificate if the browser flags this page as insecure.',
      UnsupportedCameraError: 'This browser does not expose camera access. Open the page directly in a current browser instead of an embedded preview.',
      CameraPolicyError: 'Camera access is blocked by the page or embedded preview policy. Open the localhost link directly in a browser tab.',
      NotAllowedError: 'Camera permission was blocked. In this site’s browser permissions, set Camera to Allow. Also enable Windows Settings → Privacy & security → Camera → camera access for desktop apps, then retry.',
      NotFoundError: 'No webcam was found. Connect or enable your camera, then retry.',
      NotReadableError: 'The webcam could not be opened. Close other apps using the camera and check Windows camera privacy settings, then retry.',
      OverconstrainedError: 'The camera could not meet the requested settings. Try another camera and retry.',
      SecurityError: 'Camera access is disabled by the browser or system security settings.',
      AbortError: 'Camera startup was interrupted. Retry after closing other camera apps.'
    };
    status(messages[error.name] ?? 'Camera preview could not start. Check browser camera permissions, then retry.');
  }
});
window.addEventListener('pagehide', stop);
document.addEventListener('visibilitychange', () => { if (document.hidden) stop(); });

function populate(selected) {
  for (const button of document.querySelectorAll('[data-exchange-kind]')) button.setAttribute('aria-pressed', String(button.dataset.exchangeKind === category));
  $('exchange-provider').replaceChildren(new Option('Select exchange…',''),...exchangeConnectionChoices(providers,category).map(item => new Option(item.name, item.id)));
  if (selected) $('exchange-provider').value = selected;
  updateProvider();
}
function updateProvider() {
  selectionEpoch++;
  clearTimeout(linkStatusTimer);
  stop();
  const provider = providers.find(item => item.id === $('exchange-provider').value);
  $('exchange-link-account').disabled=!provider||(provider.category==='cex'&&(pendingCexLink!==null||!existingCexLinkSetup(provider.id)));
  if (!provider){$('exchange-link-account').hidden=true;$('exchange-link-note').hidden=true;pairGeneration++;pairRows=[];pairCursor=null;renderPairOptions();$('exchange-paper').hidden=true;$('exchange-live-details').hidden=true;$('exchange-authorize').hidden=true;status('Select an exchange to start a local paper session or review live setup.');return;}
  $('exchange-network').replaceChildren(...provider.networks.map(network => new Option(provider.networkLabels?.[network]??network, network)));
  const auth=$('exchange-auth-method');auth.replaceChildren(...(provider.category==='dex'?[new Option('Device wallet and trading permissions','device-wallet')]:[new Option('Exchange API key','api-key'),...(provider.id==='coinbase'?[new Option('Sign in with Coinbase (OAuth)','oauth')]:[])]));
  $('exchange-link-account').textContent=provider.category==='cex'?'Link account':exchangeConnectionLabel(provider);
  $('exchange-link-note').textContent=provider.category==='dex'?'Connect your I-Mortal wallet. You do not need a DEX developer account or API key. Choose the trading pair, limits and period, then approve the agent session with your device biometrics.':(existingCexLinkSetup(provider.id)??'Protected linking is unavailable for this exchange.');
  const guidance = exchangeSetupGuidance(provider.id);
  $('exchange-provider-note').textContent = guidance?.note ?? 'Protected setup guidance is unavailable.';
  $('exchange-requirements').replaceChildren(...(guidance?.requirements ?? []).map(text => { const item = document.createElement('li'); item.textContent = text; return item; }));
  $('exchange-credentials').textContent = provider.category === 'cex' ? 'Complete credential setup only in protected native enrollment. Never enter credentials in this popup or in a QR code.' : provider.id==='hyperliquid' ? 'I-Mortal manages the integration. Authorize your HyperCore account and agent session. HyperCore funding and disclosed builder-fee approval are separate requirements; connecting does not deposit funds.' : 'I-Mortal manages the DEX integration. Trades use your wallet on the selected network, within your approved pairs, limits and period. Network gas, liquidity and any required token approval still apply.';
  const docs = $('exchange-docs');
  const documentationUrl = exchangeDocumentationUrl(provider.id);
  docs.hidden = documentationUrl === null;
  if (documentationUrl === null) docs.removeAttribute('href');
  else docs.href = documentationUrl;
  $('exchange-authorize').textContent = provider.category==='cex'?'Authorize agent trading':exchangeConnectionLabel(provider);
  try { drawExchangeSetup($('exchange-setup-qr'), provider.id, window.qrcode); }
  catch { $('exchange-setup-qr').hidden = true; }
  populatePairs();renderTradingMode();
}
for (const button of document.querySelectorAll('[data-exchange-kind]')) button.addEventListener('click', () => { category = button.dataset.exchangeKind; $('exchange-selection').hidden=false;populate(category==='hyper'?'hyperliquid':undefined); });
$('exchange-provider').addEventListener('change', updateProvider);
$('exchange-network').addEventListener('change', () => { selectionEpoch++;populatePairs();renderTradingMode(); });
$('exchange-trade-expiry').addEventListener('change',()=>{selectionEpoch++;stop();renderTradingMode();});
$('exchange-trading-mode').addEventListener('change',()=>{selectionEpoch++;stop();populatePairs();renderTradingMode();});
$('exchange-trading-pair').addEventListener('change',()=>{selectionEpoch++;stop();renderTradingMode();});
function populatePairs(){
 pairGeneration++;pairRows=[];pairCursor=null;$('exchange-pair-search').value='';$('exchange-pair-more').hidden=true;
 const profile=providers.find(p=>p.id===$('exchange-provider').value);
 if(profile?.category==='dex'){renderPairOptions();void loadProviderPairs(false);}
 else{pairRows=tradingPairChoices(profile,$('exchange-network').value,$('exchange-trading-mode').value).map(market=>({id:market,market,kind:'cex-request'}));$('exchange-pair-source').textContent='CEX integration remains on hold. Requested pair still requires exchange/native verification.';renderPairOptions();}
}
function renderPairOptions(){const current=$('exchange-trading-pair').value,profile=providers.find(p=>p.id===$('exchange-provider').value),filter=profile?.id==='jupiter'?'':$('exchange-pair-search').value.trim().toLowerCase();
 $('exchange-trading-pair').replaceChildren(new Option('Select trading pair…',''),...pairRows.filter(row=>!filter||[row.market,row.instrument,row.tokenIn,row.tokenOut].join(' ').toLowerCase().includes(filter)).map(row=>new Option(row.kind==='cex-request'?row.market:`${row.market} · ${row.kind} · ${row.instrument} · ${row.tokenIn} → ${row.tokenOut}`,row.id)));
 if(pairRows.some(row=>row.id===current))$('exchange-trading-pair').value=current;
}
async function loadProviderPairs(more){
 const profile=providers.find(p=>p.id===$('exchange-provider').value);if(profile?.category!=='dex')return;
 const network=$('exchange-network').value,current=++pairGeneration;if(!more){selectionEpoch++;nativePaper=null;}
 if(!more){pairRows=[];pairCursor=null;renderPairOptions();}
 $('exchange-pair-refresh').disabled=true;$('exchange-pair-more').disabled=true;$('exchange-pair-source').textContent='Loading this provider’s market metadata…';renderTradingMode();
 try{const page=await discoverTradingPairs({exchangeId:profile.id,network,cursor:more?pairCursor:null,query:profile.id==='jupiter'?$('exchange-pair-search').value.trim():'',preview});
  if(current!==pairGeneration||profile.id!==$('exchange-provider').value||network!==$('exchange-network').value)return;
  const rows=new Map(pairRows.map(row=>[row.id,row]));for(const row of page.items)rows.set(row.id,row);pairRows=[...rows.values()];pairCursor=page.nextCursor;
  $('exchange-pair-source').textContent=`${pairRows.length} provider instruments loaded${preview ? ' from a read-only snapshot' : ''}.`;
  $('exchange-pair-more').hidden=!pairCursor;renderPairOptions();renderTradingMode();
 }catch{if(current===pairGeneration){pairRows=[];pairCursor=null;renderPairOptions();$('exchange-pair-more').hidden=true;$('exchange-pair-source').textContent='Market data could not be loaded for this exchange and network.';renderTradingMode();}}
 finally{if(current===pairGeneration){$('exchange-pair-refresh').disabled=false;$('exchange-pair-more').disabled=false;}}
}
function selectedRow(){const row=pairRows.find(row=>row.id===$('exchange-trading-pair').value);if(!row)throw Error('Choose a discovered trading pair before authorizing the agent.');return row;}
function selectedPair(){return selectedRow().market;}
function selectedPairReference(){const row=selectedRow();return row.kind==='cex-request'?{}:{marketRef:row.id};}
$('exchange-pair-search').addEventListener('input',()=>{const before=$('exchange-trading-pair').value;renderPairOptions();if(before!==$('exchange-trading-pair').value){selectionEpoch++;nativePaper=null;renderTradingMode();}});
$('exchange-pair-refresh').addEventListener('click',()=>void loadProviderPairs(false));
$('exchange-pair-more').addEventListener('click',()=>void loadProviderPairs(true));
$('exchange-check').addEventListener('click', async () => {
  const exchangeId = $('exchange-provider').value, network = $('exchange-network').value;
  const requestEpoch = selectionEpoch;
  if (!providers.some(provider => provider.id === exchangeId && provider.networks.includes(network))) return;
  if (preview) { status('Design preview: requirements are shown above. Sign in with a verified device before requesting a real connection.'); return; }
  $('exchange-check').disabled = true;
  try {
    const csrfResponse = await fetch('/auth/web/csrf', { credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000) });
    if (!csrfResponse.ok) {
      if (requestEpoch === selectionEpoch && dialog.open) status('Session verification unavailable.');
      return;
    }
    const { token } = await csrfResponse.json();
    if (requestEpoch !== selectionEpoch || !dialog.open) return;
    const response = await fetch('/auth/web/exchanges/prepare', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token }, body: JSON.stringify({ exchangeId, network })
    });
    if (requestEpoch !== selectionEpoch || !dialog.open) return;
    if (response.status === 401) { status('Sign in before preparing a connection.'); return; }
    if (!response.ok) throw new Error();
    status('Setup review is ready. Check the requirements above. A live connection still requires protected native authorization.');
  } catch { if (requestEpoch === selectionEpoch && dialog.open) status('Unable to prepare this exchange connection.'); }
  finally { $('exchange-check').disabled = false; }
});
populate();

function currentPaper(){return paperAccounts.get($('exchange-provider').value+'|'+$('exchange-network').value);}
function renderPaperSummary(){const account=currentPaper();if(account)$('exchange-paper-summary').textContent=`Virtual cash: $${(Number(account.cash)/100).toFixed(2)} · ${account.orders.length} paper trades`;}
function renderTradingMode(){
 const provider=providers.find(item=>item.id===$('exchange-provider').value),paper=$('exchange-trading-mode').value==='paper';
 $('exchange-paper').hidden=!provider||!paper;$('exchange-live-details').hidden=!provider||paper;$('exchange-authorize').hidden=!provider||paper;
 const hideLink=$('exchange-selection').hidden||!provider||(provider.category!=='cex'&&paper);
 $('exchange-link-account').hidden=hideLink;
 $('exchange-link-note').hidden=hideLink;
 $('exchange-link-account').disabled=!provider||(provider.category==='cex'&&(pendingCexLink!==null||!existingCexLinkSetup(provider.id)));
 nativePaper=null;$('exchange-paper-form').querySelector('button').disabled=false;$('exchange-paper-result').textContent='';$('exchange-authorize').disabled=!provider||paper;
 if(!provider)return;
 try{const market=selectedPair();$('exchange-paper-symbol').value=market.split('/')[0];$('exchange-paper-symbol').readOnly=true;}catch{if(provider.category!=='cex')$('exchange-link-account').disabled=true;$('exchange-authorize').disabled=true;$('exchange-paper-form').querySelector('button').disabled=true;status('Choose a discovered trading pair before authorizing the agent.');return;}
 if(!validTradeExpiry($('exchange-trade-expiry').value)){status('Choose a valid trade expiry.');return;}
 if(paper){const key=provider.id+'|'+$('exchange-network').value;if(!paperAccounts.has(key))paperAccounts.set(key,new PaperAccount());renderPaperSummary();status(`${provider.name} paper session ready. Local simulation only; no exchange account is connected.`);if(hasNativeTradingTransport(window))void initializeNativePaper(provider);}
 else{status(`${provider.name} live trading is not connected. Verified credentials, registered-device authentication, 1Claw authorization and execution services are required.`);$('exchange-live-details').open=true;}
 const hyperPending=provider.id==='hyperliquid'&&(!tradeFeePolicy.hyperliquidBuilderCollectionEnabled||tradeFeePolicy.hyperliquidBuilderRateTenthsBps===null);
 $('exchange-link-account').disabled=provider.category==='cex'?(pendingCexLink!==null||!existingCexLinkSetup(provider.id)):!paper&&hyperPending;
 if(!paper&&hyperPending){$('exchange-authorize').disabled=true;status('Hyperliquid needs a verified HyperCore account and deposit, main-wallet builder approval and a disclosed builder rate. No builder rate is configured; live connection is unavailable.');}
}
async function initializeNativePaper(provider){if(preview)return;const epoch=selectionEpoch,button=$('exchange-paper-form').querySelector('button');button.disabled=true;status('Authenticating the registered device for paper trading…');try{const result=await nativeTradingRequest('connect',{exchangeId:provider.id,network:$('exchange-network').value,mode:'paper',market:selectedPair(),...selectedPairReference(),tradeExpiry:$('exchange-trade-expiry').value});if(epoch!==selectionEpoch||!dialog.open)return;if(result?.mode!=='paper'||result.deviceAuthenticated!==true||result.exchangeConnected!==false||result.exchangeId!==provider.id||result.market!==selectedPair()||(selectedPairReference().marketRef!==undefined&&result.marketRef!==selectedPairReference().marketRef))throw new Error('Device paper enrollment was not confirmed.');nativePaper=result;showNativePaper(result);button.disabled=false;status(result.engine==='kraken-cli'?'Kraken CLI paper workspace loaded. Orders require live public prices; virtual funds only.':result.engine==='delegated-paper'?`${provider.name}: 1Claw-approved agent limits active. Manual-price simulation; virtual funds only.`:`${provider.name}: device-authenticated paper session ready. Virtual funds only.`);}catch{if(epoch===selectionEpoch&&dialog.open)status('The native app did not confirm a device-authenticated paper session.');}}
function showNativePaper(result){if(!/^\d+$/.test(result.virtualCashCents)||!Number.isSafeInteger(result.trades))throw new Error('Invalid native paper account response.');$('exchange-paper-summary').textContent=`Virtual cash: $${(Number(result.virtualCashCents)/100).toFixed(2)} · ${result.trades} paper trades`;}
$('exchange-paper-form').addEventListener('submit',async event=>{event.preventDefault();if($('exchange-trading-mode').value!=='paper'||!currentPaper())return;const epoch=selectionEpoch;try{const intent={symbol:selectedPair().split('/')[0],side:$('exchange-paper-side').value,quantity:$('exchange-paper-quantity').value,price:$('exchange-paper-price').value};if(hasNativeTradingTransport(window)){if(!nativePaper)throw new Error('Registered device authentication is required.');const result=await nativeTradingRequest('paper-order',{exchangeId:$('exchange-provider').value,network:$('exchange-network').value,intent});if(epoch!==selectionEpoch||!dialog.open)return;showNativePaper(result);}else{
 try{currentPaper().order(intent);}
 catch(error){
  if(!(error instanceof PaperOrderInputError))throw error;
  $('exchange-paper-result').textContent=error.message;
  return;
 }
 renderPaperSummary();
}$('exchange-paper-result').textContent=nativePaper?.engine==='kraken-cli'?'Paper order accepted. Limit orders fill only when Kraken prices cross the limit. No live exchange order was submitted.':'Paper trade recorded at your manual price. No exchange order was submitted.';}catch{if(epoch===selectionEpoch&&dialog.open)$('exchange-paper-result').textContent='The paper order was not confirmed. Check the paper session before trying again.';}});

function exchangeActionAvailable(){
 if(!dialog.open||$('exchange-selection').hidden)return false;
 if(activeStopRequests===0)return true;
 status('Wait for Stop Active Trade to finish before starting exchange setup.');
 return false;
}
$('exchange-authorize').addEventListener('click',async()=>{
 if($('exchange-authorize').hidden||!exchangeActionAvailable())return;
 if(preview){status('Design preview: no agent session can be authorized.');return;}if($('exchange-trading-mode').value!=='live')return;const provider=providers.find(item=>item.id===$('exchange-provider').value);if(!provider)return;
 const requestEpoch=selectionEpoch;$('exchange-authorize').disabled=true;status('Waiting for 1Claw authorization and exchange verification through the native app…');
 try{const result=await nativeTradingRequest('connect',{exchangeId:provider.id,network:$('exchange-network').value,mode:'live',market:selectedPair(),...selectedPairReference(),tradeExpiry:$('exchange-trade-expiry').value,authMethod:$('exchange-auth-method').value});if(selectionEpoch!==requestEpoch||!dialog.open)return;if(result?.connected!==true||result.mode!=='live'||result.exchangeId!==provider.id||result.market!==selectedPair()||(selectedPairReference().marketRef!==undefined&&result.marketRef!==selectedPairReference().marketRef))throw new Error('The native app did not confirm this exchange connection.');status(`${provider.name}: authenticated live connection confirmed by the native app.`);}
 catch{if(selectionEpoch===requestEpoch&&dialog.open)showNativeConnectionFailure();}
 finally{if(selectionEpoch===requestEpoch)$('exchange-authorize').disabled=false;}
});

function checkCexLinkStatus(provider, selection, deadline){
 const current=()=>selection===selectionEpoch&&dialog.open;
 const expired=()=>status('Account linking was not confirmed before the status check expired. Check the protected setup window.');
 clearTimeout(linkStatusTimer);
 if(!current())return;
 const remaining=deadline-Date.now();
 if(remaining<=0){expired();return;}
 linkStatusTimer=setTimeout(async()=>{
  if(!current())return;
  if(Date.now()>=deadline){expired();return;}
  if(activeStopRequests>0){checkCexLinkStatus(provider,selection,deadline);return;}
  try{
   const result=await nativeTradingRequest('cex-link-status',{exchangeId:provider.id});
   if(!current())return;
   if(Date.now()>=deadline){expired();return;}
   if(result.status==='linked'){status(provider.name+' account linked.');return;}
   if(result.status==='expired'){status('Account authorization expired. Start setup again.');return;}
   checkCexLinkStatus(provider,selection,deadline);
  }catch{
   if(current())status('Account link status unavailable. Check the protected setup window.');
  }
 },Math.min(5000,remaining));
}

$('exchange-link-account').addEventListener('click',async()=>{
 if($('exchange-link-account').hidden||!exchangeActionAvailable())return;
 if(preview){status('Design preview: no account or agent session can be authorized.');return;}
 const provider=providers.find(item=>item.id===$('exchange-provider').value);if(!provider)return;
 if(provider.category==='cex'){
  if(pendingCexLink!==null||!existingCexLinkSetup(provider.id))return;
  const current=selectionEpoch,button=$('exchange-link-account');
  const attempt=Object.freeze({});
  pendingCexLink=attempt;
  button.disabled=true;
  status('Requesting protected setup for your existing exchange account…');
  try{
   const result=await nativeTradingRequest('cex-link-existing',{exchangeId:provider.id});
   if(current===selectionEpoch&&dialog.open&&result.setupStarted===true&&result.exchangeId===provider.id){
    status('Finish '+provider.name+' authorization in the protected setup window.');
    checkCexLinkStatus(provider,current,Date.now()+120000);
   }
  }catch{
   if(current===selectionEpoch&&dialog.open)status('Protected account linking is unavailable. No link was confirmed.');
  }finally{
   if(pendingCexLink===attempt){
    pendingCexLink=null;
    if(category==='cex')button.disabled=!existingCexLinkSetup($('exchange-provider').value);
   }
  }
  return;
 }
 const current=selectionEpoch;$('exchange-link-account').disabled=true;status('Opening secure device setup. Complete account authorization and approve trading limits.');
 try{selectedPair();const result=await nativeTradingRequest('onboard',{exchangeId:provider.id,network:$('exchange-network').value,mode:'live',market:selectedPair(),...selectedPairReference(),tradeExpiry:$('exchange-trade-expiry').value,authMethod:$('exchange-auth-method').value});if(current!==selectionEpoch||!dialog.open)return;if(result?.connected!==true||result.mode!=='live'||result.exchangeId!==provider.id||result.market!==selectedPair()||(selectedPairReference().marketRef!==undefined&&result.marketRef!==selectedPairReference().marketRef))throw Error('Account setup did not confirm a live connection.');status(provider.name+': account authorization and live connection verified by the native app.');}
 catch{if(current===selectionEpoch&&dialog.open)showNativeConnectionFailure();}finally{if(current===selectionEpoch)$('exchange-link-account').disabled=false;}
});
$('exchange-auth-method').addEventListener('change',()=>{selectionEpoch++;});
$('exchange-manage').addEventListener('click',async()=>{
 const current=selectionEpoch, root=$('exchange-linked-connections');
 const button=$('exchange-manage');
 if(button.disabled)return;
 button.disabled=true;
 root.replaceChildren();
 try{
  const connections=await nativeTradingRequest('status',{});
  if(current!==selectionEpoch||!dialog.open)return;
  if(!Array.isArray(connections))throw Error();
  const seen=new Set();
  const rows=connections.map(connection=>{
   const provider=providers.find(item=>item.id===connection.exchangeId);
   const id=connection.connectionId.toLowerCase();
   if(!provider||seen.has(id)||(connection.network!==undefined&&!provider.networks.includes(connection.network)))throw Error();
   seen.add(id);
   const row=document.createElement('div'),name=document.createElement('p');
   const market=connection.market;
   const pair=typeof market==='string'&&/^[a-z0-9@._:-]{1,80}[/][a-z0-9@._:-]{1,80}$/i.exec(market)?.[0]===market?market:'Pair unavailable';
   name.textContent=provider.name+' | '+pair+' | '+(connection.connected?'Authorized':'Authorization expired or revoked');
   row.append(name);
   for(const action of ['disconnect','revoke']){
    const control=document.createElement('button');
    control.type='button';
    control.textContent=action==='disconnect'?'Disconnect':'Revoke trading permission';
    control.addEventListener('click',async()=>{
     if(!dialog.open||!root.contains(row)||row.querySelector('button:disabled'))return;
     const controls=row.querySelectorAll('button');
     controls.forEach(item=>{item.disabled=true;});
     try{
      await nativeTradingRequest(action,{connectionId:connection.connectionId});
      if(dialog.open&&root.contains(row)){
       row.remove();
       status(action==='disconnect'?'Connection disconnected.':'Connection permission revoked.');
      }
     }catch{
      if(dialog.open&&root.contains(row)){
       status('The native app did not confirm the connection update. Refresh connections before trying again.');
      }
     }
    });
    row.append(control);
   }
   return row;
  });
  if(rows.length)root.replaceChildren(...rows);
  else root.textContent='No active native connections.';
 }catch{if(current===selectionEpoch&&dialog.open)status('Unable to load native exchange connections.');}
 finally{button.disabled=false;}
});
