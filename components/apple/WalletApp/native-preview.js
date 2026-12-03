// Offline presentation only. No authentication, storage, API or native messages.
const previewDismiss = mountMobileMenuDismiss(document, {mobileOnly: false});
const previewNavigation = mountPersistentNavigation(document);
const previewFeedback = mountUIFeedback(document, {nativeFeedback: {
  emit: kind => window.webkit?.messageHandlers?.previewFeedback?.postMessage(kind)
}});
const byId = id => document.getElementById(id);
document.body.classList.add('native-wallet-preview');
const media = matchMedia('(prefers-color-scheme: dark)');
let theme = new URLSearchParams(location.search).get('theme') || 'auto';
const applyTheme = () => {
  const resolved = ['light', 'dark'].includes(theme) ? theme : media.matches ? 'dark' : 'light';
  document.documentElement.dataset.theme = resolved;
  document.querySelectorAll('[data-theme-choice]').forEach(button => {
    button.setAttribute('aria-pressed', String(button.dataset.themeChoice === (button.parentElement.querySelector('[data-theme-choice="auto"]') ? theme : resolved)));
  });
  document.querySelectorAll('.native-preview a').forEach(link => {
    const url = new URL(link.href);
    url.searchParams.set('theme', theme);
    link.href = url.href;
  });
};
media.addEventListener('change', () => { if (theme === 'auto') applyTheme(); });

const notice = label => {
  let dialog = byId('native-preview-notice');
  if (!dialog) {
    dialog = document.createElement('aside');
    dialog.id = 'native-preview-notice';
    dialog.className = 'native-preview-notice';
    const title = document.createElement('h2'); title.textContent = 'Not connected';
    const message = document.createElement('p'); message.id = 'native-preview-message';
    const close = document.createElement('button'); close.type = 'button'; close.textContent = 'Close';
    close.dataset.previewNoticeClose = '';
    dialog.append(title, message, close); document.body.append(dialog);
  }
  byId('native-preview-message').textContent = `${label || 'This action'} requires a connected service. This offline preview cannot sign in, create accounts, connect exchanges, access a camera, copy a wallet address or submit transactions. No request was sent.`;
  const host = document.activeElement?.closest('dialog[open]') || [...document.querySelectorAll('dialog[open]')].at(-1) || document.body;
  if (dialog.parentElement !== host) host.append(dialog);
  // Disconnected actions explain their status without blocking navigation.
  dialog.setAttribute('role', 'status');
  dialog.hidden = false;
};
const open = id => {
  const dialog = byId(id);
  if (!(dialog instanceof HTMLDialogElement)) { notice('This screen'); return; }
  if (!dialog.querySelector('.native-dialog-note')) {
    const note = document.createElement('p'); note.className = 'native-dialog-note';
    note.textContent = 'Offline UI preview · no credentials, permissions, quotes or transactions are submitted.';
    dialog.prepend(note);
  }
  if (!dialog.open) dialog.showModal();
};
const show = () => {
  const account = document.getElementById('login-view');
  if (account) {
    const register = location.hash === '#register';
    document.querySelectorAll('.view').forEach(view => { view.hidden = view.id !== (register ? 'register-view' : 'login-view'); });
    for (const id of ['login-tab', 'register-tab']) {
      const tab = document.getElementById(id);
      const active = id === (register ? 'register-tab' : 'login-tab');
      tab.classList.toggle('active', active);
      if (active) tab.setAttribute('aria-current', 'page'); else tab.removeAttribute('aria-current');
    }
  }
  const wallet = document.getElementById('wallet-home');
  if (wallet) {
    const view = ['#activity', '#inference'].includes(location.hash) ? location.hash.slice(1) : 'home';
    wallet.hidden = view !== 'home';
    byId('activity').hidden = view !== 'activity';
    byId('inference-account').hidden = view !== 'inference';
  }
};
const openSetting = key => {
  const body = byId('settings-detail-body');
  body.replaceChildren();
  const source = byId('setting-' + key);
  byId('settings-detail-title').textContent = key.replaceAll('-', ' ');
  if (source) body.append(source.content.cloneNode(true));
  else { const text = document.createElement('p'); text.textContent = 'This service or document is not connected in the offline preview.'; body.append(text); }
  open('settings-detail-dialog'); applyTheme();
};
const actions = {
  'open-settings': 'settings-dialog', 'open-payments': 'payment-dialog',
  'connect-exchange': 'exchange-dialog', 'bot-open-exchanges': 'exchange-dialog', 'settings-scan': 'exchange-dialog',
  'open-market-search': 'search-dialog',
  'inference-register-open': 'inference-register-dialog', 'inference-service-open': 'inference-service-dialog',
  'inference-policy-open': 'inference-policy-dialog', 'inference-review-collection': 'inference-review-dialog',
  'bnkr-open': 'bankr-dialog', 'bankr-club-open': 'bankr-club-dialog',
  'bankr-connect-account': 'bankr-account-dialog', 'bankr-create-account': 'bankr-account-dialog',
};
document.addEventListener('submit', event => {
  event.preventDefault();
  if (event.target.id === 'market-search-form') { renderPreviewCatalog(); return; }
  notice('Submitting this form');
}, true);
document.addEventListener('click', event => {
  if (!(event.target instanceof Element)) return;
  if (event.target.closest('#intro-screen')) return;
  if (event.target.closest('.bankr-keyboard')) return;
  if (event.target.closest('[data-preview-catalog]')) return;
  if (event.target.closest('[aria-disabled="true"]')) { event.preventDefault(); notice('Opening this link'); return; }
  const button = event.target.closest('button');
  if (!button) return;
  event.preventDefault();
  const data = button.dataset;
  if ('previewNoticeClose' in data) { byId('native-preview-notice').hidden = true; return; }
  const action = data.action || data.coinAction;
  if (data.themeChoice) { theme = data.themeChoice; applyTheme(); return; }
  const close = data.close || data.inferenceClose || (button.id.endsWith('-close') ? button.closest('dialog')?.id : null);
  if (close || 'inferenceMarketClose' in data || button.closest('form[data-preview-close]')) {
    const dialog = close ? byId(close) : button.closest('dialog');
    dialog?.close(); return;
  }
  if (data.view && ['home', 'activity', 'inference'].includes(data.view)) { hideNav(); location.hash = data.view; return; }
  if (data.setting) { openSetting(data.setting); return; }
  if (['tokens-tab', 'data-tab'].includes(button.id)) {
    const dataTab = button.id === 'data-tab';
    byId('tokens-panel').hidden = dataTab; byId('data-panel').hidden = !dataTab;
    byId('tokens-tab').setAttribute('aria-selected', String(!dataTab));
    byId('data-tab').setAttribute('aria-selected', String(dataTab)); return;
  }
  if (['bankr-membership-tab', 'bankr-credits-tab'].includes(button.id)) {
    const credits = button.id === 'bankr-credits-tab';
    byId('bankr-membership-panel').hidden = credits; byId('bankr-credits-panel').hidden = !credits; return;
  }
  if (button.id === 'delete-account-open') { openSetting('delete'); return; }
  if (button.id === 'open-nav-menu') { const nav = byId('nav-menu'); nav.hidden = !nav.hidden; button.setAttribute('aria-expanded', String(!nav.hidden)); if (!nav.hidden) positionNav(); return; }
  if (button.id === 'address-options') { const menu = byId('account-options'); menu.hidden = !menu.hidden; return; }
  if (button.id === 'coin-more') {
    const menu = byId('coin-more-menu'); menu.hidden = !menu.hidden;
    button.setAttribute('aria-expanded', String(!menu.hidden)); return;
  }
  if (button.id === 'token-search-toggle') return; // Shared holdings-only search owns this control.
  if (data.tokenPicker || 'openSearch' in data) { catalogTarget=data.tokenPicker || null; byId('wallet-search').value='';const filter=byId('market-networks').querySelector('select');if(filter){filter.value='';filter.dispatchEvent(new Event('change'));}renderPreviewCatalog(); open('search-dialog'); return; }
  if (data.action === 'inference') { location.hash = 'inference'; return; }
  if (action === 'swap') { open('swap-dialog'); return; }
  if (action === 'bot') { open('bot-dialog'); return; }
  if (['buy', 'sell', 'send', 'receive'].includes(action)) {
    if(data.coinAction)selectProfileAsset();
    byId('transaction-title').textContent = action[0].toUpperCase() + action.slice(1);
    const sectionModes = {'buy-funding': 'buy', 'buy-crypto-funding': 'buy', 'sell-methods': 'sell', 'sell-crypto-panel': 'sell'};
    for (const [id, mode] of Object.entries(sectionModes)) if (byId(id)) byId(id).hidden = mode !== action;
    for (const [id,visible] of Object.entries({'transaction-amount-field':action!=='receive','transaction-destination-field':action==='send','receive-address':action==='receive'})) byId(id).hidden=!visible;
    open('transaction-dialog'); return;
  }
  if (data.exchangeKind) {
    byId('exchange-title').textContent = data.exchangeKind === 'hyper' ? 'Connect Hyper' : `Connect ${data.exchangeKind.toUpperCase()}`;
    for (const control of document.querySelectorAll('[data-exchange-kind]')) control.setAttribute('aria-pressed', String(control === button));
    notice('Live exchange networks and trading pairs'); return;
  }
  if (data.inferenceProduct) {
    for (const kind of ['services', 'opportunities']) byId(`inference-${kind}-panel`).hidden = kind !== data.inferenceProduct;
    return;
  }
  if (button.id === 'sign-out-settings') { location.href = `index.html?theme=${encodeURIComponent(theme)}`; return; }
  if (actions[button.id]) { open(actions[button.id]); return; }
  notice(button.getAttribute('aria-label') || button.textContent.trim() || 'This action');
});
const hideNav = () => {
  const nav = byId('nav-menu'); if (nav) nav.hidden = true;
  byId('open-nav-menu')?.setAttribute('aria-expanded', 'false');
};
const positionNav = () => {
  const nav = byId('nav-menu'), button = byId('open-nav-menu');
  if (!nav || nav.hidden || !button) return;
  const rect = button.getBoundingClientRect();
  const width = document.documentElement.clientWidth;
  nav.style.left = Math.max(8, Math.min(width - nav.offsetWidth - 8, rect.left + rect.width / 2 - nav.offsetWidth / 2)) + 'px';
  nav.parentElement?.style.setProperty('--nav-popup-left', nav.style.left);
  const webBelow=location.protocol!=='imortal-preview:' && !matchMedia('(max-width:650px), (hover:none) and (pointer:coarse)').matches;
  nav.style.position='fixed';
  nav.style.top = (webBelow?rect.bottom+8:Math.max(8, rect.top - nav.offsetHeight - 8)) + 'px';
};
window.addEventListener('resize', positionNav);
window.visualViewport?.addEventListener('resize', positionNav);
document.addEventListener('scroll', positionNav, true);
document.addEventListener('click', event => {
  if (event.target instanceof Element && !event.target.closest('#nav-menu,#open-nav-menu')) hideNav();
  if (event.target instanceof Element && !event.target.closest('#coin-more,#coin-more-menu')) {
    if (byId('coin-more-menu')) byId('coin-more-menu').hidden = true;
    byId('coin-more')?.setAttribute('aria-expanded', 'false');
  }
});
// iOS overlay scrollbars disappear automatically. This small rail stays visible
// beneath overflowing actions without changing the platform scrollbar policy.
const carousel = document.querySelector('.action-carousel');
if (carousel) {
  const rail = document.createElement('div'), thumb = document.createElement('span');
  rail.className = 'native-carousel-scroll'; rail.setAttribute('role', 'progressbar');
  rail.setAttribute('aria-label', 'Wallet actions scroll position');
  rail.setAttribute('aria-valuemin', '0'); rail.setAttribute('aria-valuemax', '100');
  rail.append(thumb); carousel.after(rail);
  const update = () => {
    const range = Math.max(0, carousel.scrollWidth - carousel.clientWidth);
    rail.hidden = range === 0;
    const ratio = range ? Math.max(0, Math.min(1, carousel.scrollLeft / range)) : 0;
    const width = carousel.scrollWidth ? Math.min(100, carousel.clientWidth / carousel.scrollWidth * 100) : 100;
    thumb.style.width = width + '%'; thumb.style.marginLeft = ratio * (100 - width) + '%';
    rail.setAttribute('aria-valuenow', String(Math.round(ratio * 100)));
  };
  carousel.addEventListener('scroll', update, {passive: true});
  window.addEventListener('resize', update);
  if (typeof ResizeObserver !== 'undefined') new ResizeObserver(update).observe(carousel);
  update();
}
// Native dialog cancellation otherwise closes on the first Escape key.
let lastEscape = null;
document.addEventListener('close', () => { lastEscape = null; }, true);
document.addEventListener('cancel', event => { if (event.target instanceof HTMLDialogElement) event.preventDefault(); }, true);
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') { lastEscape = null; return; }
  if (event.repeat) return;
  event.preventDefault();
  const dialog = [...document.querySelectorAll('dialog[open]')].at(-1);
  const surface = dialog || (byId('nav-menu')?.hidden === false ? byId('nav-menu') : null);
  const now = performance.now();
  if (surface && lastEscape?.surface === surface && now - lastEscape.time <= 500) {
    if (dialog) dialog.close(); else hideNav();
    lastEscape = null;
  } else lastEscape = surface ? {surface, time: now} : null;
});
// Read-only/credential fields remain unavailable; all editable preview fields use
// the shared in-app pad, including dynamically cloned settings/search controls.
const keyboardBound = new WeakSet();
const keyboardDisposers = [];
const mountPreviewKeyboards = () => {
  const groups = new Map();
  for (const field of document.querySelectorAll('input,textarea')) {
    if (field.id === 'token-search-input' || keyboardBound.has(field) || field.disabled || field.readOnly || ['hidden','checkbox','radio','file','button','submit'].includes(field.type)) continue;
    const host = field.closest('dialog') || document.body;
    if (!groups.has(host)) groups.set(host, []);
    groups.get(host).push(field); keyboardBound.add(field);
  }
  for (const [host, inputs] of groups) {
    let panel = host;
    if (host === document.body) {
      panel = document.createElement('section'); panel.className = 'native-preview-typing-pad';
      panel.open = true; document.body.append(panel);
    } else host.classList.add('wallet-typing-dialog');
    keyboardDisposers.push(bindBankrKeyboard({dialog: panel, input: inputs[0], inputs, log: host,
      scrollArea: host === document.body ? document : host, submitLabel: 'Done',
      pinToBottom: false, emulate: true, forceOnscreen: true}));
  }
};
mountPreviewKeyboards();
const keyboardObserver = new MutationObserver(mountPreviewKeyboards);
keyboardObserver.observe(document.body, {childList: true, subtree: true});
window.addEventListener('pagehide', () => {
  keyboardObserver.disconnect(); previewDismiss?.destroy();
  previewFeedback?.destroy();
  previewNavigation?.destroy();
  for (const dispose of keyboardDisposers) dispose();
}, {once: true});
window.addEventListener('hashchange', show);
let renderPreviewCatalog = () => {};
let catalogTarget=null;let selectProfileAsset=()=>{};
byId('open-market-search')?.addEventListener('click',()=>{catalogTarget=null;renderPreviewCatalog();});
const previewTokenSearch = mountWalletTokenSearch(document);
window.addEventListener('pagehide',()=>previewTokenSearch?.destroy(),{once:true});
if (globalThis.imortalPreviewCatalog && byId('wallet-search-results')) {
  const catalog = globalThis.imortalPreviewCatalog;
  const list = byId('wallet-search-results'), query = byId('wallet-search');
  const filter = document.createElement('select'); filter.dataset.previewCatalog = '';
  filter.setAttribute('aria-label', 'Filter coins by network');
  for (const network of [{id: '', name: 'All networks'}, ...catalog.networks]) {
    const option = document.createElement('option'); option.value = network.id; option.textContent = network.name; filter.append(option);
  }
  filter.hidden=true;
  const carousel=byId('market-networks');carousel.replaceChildren(filter);
  for(const network of [{id:'',name:'All networks'},...catalog.networks]){
    const button=document.createElement('button');button.type='button';button.className='market-network';button.dataset.previewCatalog='';button.dataset.network=network.id;button.title=network.name+(network.logoKind==='native-asset'?' (native asset icon)':'');button.setAttribute('aria-label',network.name);button.setAttribute('aria-pressed',String(!network.id));
    const avatar=document.createElement('span');avatar.className='market-avatar';avatar.textContent=network.id?network.name.slice(0,2).toUpperCase():'All';
    if(network.logo){const img=document.createElement('img');img.src='network-'+network.logo.split('/').at(-1);img.alt='';img.loading='lazy';img.addEventListener('error',()=>img.remove(),{once:true});avatar.append(img);}
    button.append(avatar);button.addEventListener('click',()=>{filter.value=network.id;filter.dispatchEvent(new Event('change'));});carousel.append(button);
  }
  filter.addEventListener('change',()=>{for(const button of carousel.querySelectorAll('[data-network]'))button.setAttribute('aria-pressed',String(button.dataset.network===filter.value));});
  byId('market-networks-status').textContent = `${catalog.networks.length} networks · public directory snapshot · ${catalog.snapshotDate}`;
  const count = byId('market-feed-count'); let limit = 100;
  const more = byId('market-load-more'); more.dataset.previewCatalog = '';
  const networkName = id => catalog.networks.find(n=>n.id===id)?.name || id;
  const coinNetworks = coin => catalog.networks.filter(n => Object.hasOwn(coin.platforms,n.id) || n.nativeCoin===coin.id);
  // Bind artwork to provider coin IDs, never ticker symbols (tickers collide).
  const bundledCoinIcons={'ethereum':'ETH','weth':'WETH','wrapped-bitcoin':'WBTC','tether':'USDT','usd-coin':'USDC','uniswap':'UNI','solana':'SOL','chainlink':'LINK','dai':'DAI','curve-dao-token':'CRV','compound-governance-token':'COMP','bitcoin':'BTC','aave':'AAVE'};
  const coinLogo = coin => /^\/images\/coins\/catalog-[a-f0-9]{24}\.(png|jpg)$/.test(coin.logo||'')?'coin-'+coin.logo.split('/').at(-1):bundledCoinIcons[coin.id]?'token-'+bundledCoinIcons[coin.id]+'.png':null;
  const symbolIcon = coin => {const icon=document.createElement('span');icon.className='preview-token-icon';const fallback=document.createElement('span');fallback.textContent=coin.symbol.toUpperCase().slice(0,2);icon.append(fallback);const src=coinLogo(coin);if(src){const img=document.createElement('img');img.src=src;img.alt='';img.loading='lazy';img.addEventListener('load',()=>{fallback.hidden=true;});img.addEventListener('error',()=>{img.remove();fallback.hidden=false;icon.title='Provider logo unavailable';},{once:true});icon.append(img);}else icon.title='Provider logo unavailable';return icon;};
  const money = value => typeof value==='number'&&Number.isFinite(value)&&value>=0?new Intl.NumberFormat(undefined,{style:'currency',currency:'USD',maximumSignificantDigits:8}).format(value):'Unavailable';
  const stats = coin => {const node=document.createElement('span');node.className='preview-coin-stats';const market=coin.market||{};const change=typeof market.change24h==='number'&&Number.isFinite(market.change24h)?`${market.change24h>0?'+':''}${market.change24h.toFixed(2)}%`:'Unavailable';node.textContent=`Price ${money(market.priceUsd)} · 24h ${change} · Cap ${money(market.marketCapUsd)} · Volume ${money(market.volume24hUsd)}`;node.title=market.observedAt?`Saved provider observation: ${market.observedAt}. Not a live quote.`:'No provider market observation bundled';return node;};
  const selectIds=['swap-network','transaction-network'];
  for(const id of selectIds){const select=byId(id);select.replaceChildren();for(const n of catalog.networks){const option=document.createElement('option');option.value=n.id;option.textContent=n.name;select.append(option);}if([...select.querySelectorAll('option')].some(o=>o.value==='ethereum'))select.value='ethereum';}
  const updateAssets = (selectId,networkId) => {const select=byId(selectId),network=byId(networkId).value,previous=select.value,native=catalog.networks.find(n=>n.id===network)?.nativeCoin,fragment=document.createDocumentFragment();for(const coin of catalog.coins.filter(c=>Object.hasOwn(c.platforms,network)||native===c.id)){const option=document.createElement('option');option.value=coin.id;option.textContent=`${coin.symbol.toUpperCase()} · ${coin.name}`;fragment.append(option);}select.replaceChildren(fragment);const preferred=({'ETH':'ethereum','USDC':'usd-coin','USDT':'tether','BTC':'bitcoin','SOL':'solana'}[previous] || previous) || (selectId==='buy-token'?'usd-coin':'ethereum');if([...select.querySelectorAll('option')].some(o=>o.value===preferred))select.value=preferred;};
  let previousAssetNetworks='';
  const syncAssets=()=>{const key=selectIds.map(id=>byId(id).value).join('|');if(key!==previousAssetNetworks){previousAssetNetworks=key;for(const [id,network] of [['sell-token','swap-network'],['buy-token','swap-network'],['transaction-asset','transaction-network'],['buy-crypto-asset','transaction-network']])updateAssets(id,network);}for(const [target,id] of [['swap-in','sell-token'],['swap-out','buy-token']]){const button=document.querySelector(`[data-token-picker="${target}"]`),coin=catalog.coins.find(c=>c.id===byId(id).value);if(coin&&button){button.replaceChildren(symbolIcon(coin),document.createTextNode(coin.symbol.toUpperCase()+' ▾'));button.classList.remove('icon-button');button.classList.add('preview-asset-button');}}};
  for(const id of selectIds)byId(id).addEventListener('change',syncAssets);
  syncAssets();
  const nativeCoins = new Map(catalog.networks.map(n => [n.id, n.nativeCoin]));
  const inNetwork = coin => !filter.value || Object.hasOwn(coin.platforms, filter.value) || nativeCoins.get(filter.value) === coin.id;
  let profileCoin=null;
  selectProfileAsset=()=>{if(!profileCoin)return;const networks=coinNetworks(profileCoin);if(!networks.length)return;byId('transaction-network').value=networks.find(n=>n.id===filter.value)?.id||networks[0].id;syncAssets();byId('transaction-asset').value=profileCoin.id;};
  const showCoin = (coin, details=true) => {
    if(catalogTarget){const id={'swap-in':'sell-token','swap-out':'buy-token','transaction':'transaction-asset','crypto-pay':'buy-crypto-asset'}[catalogTarget];const select=byId(id);if(select&&[...select.querySelectorAll('option')].some(o=>o.value===coin.id)){select.value=coin.id;syncAssets();byId('search-dialog').close();catalogTarget=null;}return;}
    profileCoin=coin;
    byId('coin-title').textContent = coin.name; byId('coin-symbol').textContent = coin.symbol.toUpperCase();
    const contracts = Object.entries(coin.platforms).filter(([, address]) => address);
    const contract = byId('coin-contract'); if (contract) contract.textContent = contracts.map(([chain, address]) => `${chain}: ${address}`).join('\n') || 'No contract address supplied by this catalog.';
    const networks = byId('coin-networks');
    networks.replaceChildren();
    for (const network of catalog.networks.filter(n => Object.hasOwn(coin.platforms, n.id) || n.nativeCoin === coin.id)) {
      const text = document.createElement('span'); text.textContent = network.name; networks.append(text);
    }
    byId('coin-detail-status').textContent = `CoinGecko directory snapshot · ${catalog.snapshotDate}. ${coin.market?.observedAt?'Market snapshot '+coin.market.observedAt+'.':'Market data unavailable.'} Not live quotes or a guarantee of tradability.`;
    byId('coin-price').textContent=money(coin.market?.priceUsd);
    byId('coin-price-change').textContent=typeof coin.market?.change24h==='number'&&Number.isFinite(coin.market.change24h)?coin.market.change24h.toFixed(2)+'%':'Unavailable';
    byId('coin-market-cap').textContent=money(coin.market?.marketCapUsd);
    byId('coin-volume').textContent=money(coin.market?.volume24hUsd);
    const logo = byId('coin-logo'); if (logo) {const src=coinLogo(coin);logo.hidden=!src;if(src){logo.src=src;logo.alt=coin.name;logo.onerror=()=>{logo.hidden=true;};}else logo.removeAttribute('src');}
    let detailStats=byId('preview-coin-detail-stats');if(!detailStats){detailStats=document.createElement('p');detailStats.id='preview-coin-detail-stats';byId('coin-detail-status').before(detailStats);}detailStats.replaceChildren(stats(coin));
    if(details)open('coin-dialog');
  };
  renderPreviewCatalog = () => {
    const text = query.value.trim().toLocaleLowerCase();
    const pickerNetwork=catalogTarget?byId(catalogTarget.startsWith('swap')?'swap-network':'transaction-network').value:null;
    const rows = catalog.coins.filter(c => (!pickerNetwork || Object.hasOwn(c.platforms,pickerNetwork) || nativeCoins.get(pickerNetwork)===c.id) && inNetwork(c) && (!text || [c.name, c.symbol, c.id, ...Object.values(c.platforms)].some(v => v.toLocaleLowerCase().includes(text))));
    const fragment = document.createDocumentFragment();
    for (const coin of rows.slice(0, limit)) {
      const button = document.createElement('button'); button.type = 'button'; button.className = 'native-catalog-coin'; button.dataset.previewCatalog = '';
      const name = document.createElement('strong'), symbol = document.createElement('span');
      name.textContent = coin.name; symbol.textContent = coin.symbol.toUpperCase() + ' · ' + coin.id;
      button.dataset.coinId=coin.id;
      button.append(symbolIcon(coin), name, symbol, stats(coin)); button.setAttribute('aria-expanded','false');
      const choice=document.createElement('div');choice.className='market-token-choice';choice.append(button);
      button.addEventListener('click', () => {
        if(catalogTarget){showCoin(coin);return;}
        const wasOpen=button.getAttribute('aria-expanded')==='true';
        for(const menu of list.querySelectorAll('.market-token-actions'))menu.remove();
        for(const row of list.querySelectorAll('.native-catalog-coin'))row.setAttribute('aria-expanded','false');
        if(wasOpen)return;
        const menu=document.createElement('div');menu.className='market-token-actions';menu.dataset.previewCatalog='';menu.setAttribute('role','group');menu.setAttribute('aria-label',`${coin.name} actions`);
        for(const [action,label] of [['buy','Buy'],['sell','Sell'],['send','Send'],['receive','Receive'],['details','Coin details']]){
          const item=document.createElement('button');item.type='button';item.dataset.catalogAction=action;item.textContent=label;
          item.addEventListener('click',()=>{showCoin(coin,action==='details');if(action!=='details'){byId('search-dialog').close();document.querySelector(`[data-coin-action="${action}"]`).click();}menu.remove();button.setAttribute('aria-expanded','false');});menu.append(item);
        }
        choice.append(menu);button.setAttribute('aria-expanded','true');
      });fragment.append(choice);
    }
    list.replaceChildren(fragment); more.hidden = rows.length <= limit;
    more.textContent = `Show next ${Math.min(100, Math.max(0, rows.length - limit))} coins (${rows.length - Math.min(limit, rows.length)} remaining)`;
    count.textContent = `${rows.length.toLocaleString()} of ${catalog.coins.length.toLocaleString()} catalog coins`;
    byId('market-search-status').textContent = rows.length ? 'Tap a coin for Buy, Sell, Send, Receive and Coin details.' : 'No matching catalog entries.';
    byId('market-coverage').textContent = `${catalog.source}. Directory snapshot ${catalog.snapshotDate}. Prices and statistics are saved provider observations, not live quotes; missing data is marked unavailable. Directory listings are not security verification or a guarantee of tradability. All entries are searchable; Show next continues through the complete snapshot.`;
  };
  query.addEventListener('input', () => { limit = 100; renderPreviewCatalog(); });
  filter.addEventListener('change', () => { limit = 100; renderPreviewCatalog(); });
  more.addEventListener('click', () => { limit += 100; renderPreviewCatalog(); });
  renderPreviewCatalog();
}
for (const id of ['wallet-status', 'transactions-status']) {
  const status = byId(id); if (status) status.textContent = 'Offline preview · account services are not connected.';
}
for (const select of document.querySelectorAll('select')) {
  if (!select.options.length) { const option = document.createElement('option'); option.textContent = 'Live catalog not connected'; select.append(option); }
}
applyTheme();
show();
