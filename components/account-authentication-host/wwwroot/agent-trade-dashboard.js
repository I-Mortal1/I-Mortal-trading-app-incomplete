import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';
import {getPreferences} from './wallet-preferences.mjs';
import {validAgentTradePerformance} from './agent-trade-performance.mjs';

const principal = document.getElementById('agent-trade-principal');
const pnl = document.getElementById('agent-trade-pnl');
const status = document.getElementById('agent-trade-feed-status');
let reading = false;
let latest = null;
let receivedAt = 0;
let generation = 0;
let pendingStops = 0;
let pageActive = true;
let accountAccess = false;

function render() {
 if (getPreferences().hideBalances) {
  principal.textContent = pnl.textContent = '••••';
  status.textContent = '';
  return;
 }
 if (pendingStops > 0) {
  principal.textContent = pnl.textContent = '—';
  status.textContent = 'Stopping agent trades…';
  return;
 }
 const now = Date.now();
 if (latest && (!hasNativeTradingTransport(window) || now < receivedAt || now - receivedAt > 30000 ||
     !validAgentTradePerformance(latest, now))) {
  generation++;
  latest = null;
  receivedAt = 0;
 }
 if (!latest) {
  principal.textContent = pnl.textContent = '—';
  status.textContent = 'Live agent trade data unavailable';
  return;
 }
 if (latest.active === false) {
  principal.textContent = pnl.textContent = '—';
  status.textContent = 'No active agent trades';
  return;
 }
 const formatter = new Intl.NumberFormat(undefined, {style:'currency', currency:latest.currency});
 const scale = 10 ** formatter.resolvedOptions().maximumFractionDigits;
 principal.textContent = formatter.format(Number(latest.principalMinor) / scale);
 pnl.textContent = formatter.format(Number(latest.pnlMinor) / scale);
 status.textContent = 'Live';
}

async function refresh() {
 render();
 if (reading || !pageActive || !accountAccess || pendingStops > 0 || document.hidden || getPreferences().hideBalances || !hasNativeTradingTransport(window)) return;
 reading = true;
 const version = generation;
 const requestedAt = Date.now();
 try {
  const value = await nativeTradingRequest('agent-trade-performance', {});
  if (generation === version) {
   const arrivedAt = Date.now();
   latest = hasNativeTradingTransport(window) && arrivedAt >= requestedAt && arrivedAt >= receivedAt &&
    validAgentTradePerformance(value, arrivedAt) ? value : null;
   receivedAt = latest ? arrivedAt : 0;
  }
 } catch {
  if (generation === version) latest = null;
 } finally {
  reading = false;
  if (generation !== version && pageActive) void refresh();
  else render();
 }
}

function invalidate() {
 generation++;
 latest = null;
 receivedAt = 0;
 void refresh();
}
for (const event of ['imortal-account-access-lost', 'imortal-session-ended']) {
 window.addEventListener(event, () => {
  accountAccess = false;
  invalidate();
 });
}
window.addEventListener('imortal-account-loaded', () => {
 if (!pageActive) return;
 accountAccess = true;
 invalidate();
});
window.addEventListener('imortal-agent-trade-updated', invalidate);
window.addEventListener('imortal-agent-stop-started', () => {pendingStops++;invalidate();});
window.addEventListener('imortal-agent-stop-finished', () => {pendingStops=Math.max(0,pendingStops-1);invalidate();});
window.addEventListener('imortal-preferences-change', invalidate);
document.addEventListener('visibilitychange', invalidate);
window.addEventListener('pagehide', () => {
 pageActive = false;
 accountAccess = false;
 invalidate();
});
window.addEventListener('pageshow', event => {
 pageActive = true;
 if (event.persisted) invalidate();
});
setInterval(refresh, 5000);
void refresh();
