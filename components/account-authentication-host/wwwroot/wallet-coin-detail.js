import{setDirection,seriesChange}from'./market-direction.mjs';
import {createCoinDataReader} from './coin-data.mjs?v=complete-market-data-20261015';
import {createCoinHistoryReader} from './coin-history.mjs?v=complete-market-data-20261015';
import {bindAddressCopy,shortAddress} from './wallet-address-copy.mjs';
import {iconUrl,sourceNames} from './market-feed.mjs';
import {walletRequest,previewMode} from './wallet-api.mjs';
import {getPreferences} from './wallet-preferences.mjs';
const dataReader=createCoinDataReader((...args)=>fetch(...args));const historyReader=createCoinHistoryReader();let prefetching=0;
window.addEventListener('imortal-coin-prefetch',event=>{const coin=event.detail;if(!coin?.detailKey||prefetching>=2||document.hidden)return;prefetching++;void Promise.allSettled([historyReader.load(coin,'1d'),dataReader.load(coin)]).finally(()=>prefetching--);});
const $=id=>document.getElementById(id),dialog=$('coin-dialog');
let token=null,range='1d',generation=0,controller=null,timer=null,prices=[],position=null,plot=[],hoverIndex=0,networkMetadata=null,historyRetry=null;
let positionRequest=null,positionAccountAvailable=true;
const previousStatistics=new Map();
let chartWidth=720,chartHeight=240;
function chartBounds(){
 const rect=$('coin-chart-svg').getBoundingClientRect();
 if(rect.width>0&&rect.height>0){chartWidth=rect.width;chartHeight=rect.height;}
 $('coin-chart-svg').setAttribute('viewBox',`0 0 ${chartWidth} ${chartHeight}`);
 $('coin-chart-cursor').setAttribute('y2',chartHeight);
 const right=chartWidth-Math.min(120,Math.max(100,chartWidth*.3));
 return {left:8,right,top:20,bottom:chartHeight-20};
}
const resetContractCopy=bindAddressCopy($('copy-coin-contract'),$('coin-contract-copy-status'),()=>token?.address||null);
const usd=value=>typeof value==='number'&&Number.isFinite(value)?new Intl.NumberFormat(undefined,{style:'currency',currency:'USD',...(value>0&&value<1?{maximumSignificantDigits:8}:{maximumFractionDigits:2})}).format(value):'—';
const percent=value=>typeof value==='number'&&Number.isFinite(value)?(value>0?'+':'')+value.toFixed(2)+'%':'—';
const metric=(id,value)=>{$(id).textContent=value;};
function safeLink(raw){try{const url=new URL(raw);return url.protocol==='https:'&&!url.username&&!url.password&&!url.port&&url.hostname!=='localhost'&&!url.hostname.endsWith('.localhost')&&!/^\d+(?:\.\d+){3}$/.test(url.hostname)?url.href:null;}catch{return null;}}
function renderPosition(){const hidden=getPreferences().hideBalances;const number=value=>hidden?'••••••':usd(value);metric('coin-balance',hidden?'••••••':typeof position?.balance==='number'?position.balance.toLocaleString()+' '+token?.symbol:'—');metric('coin-balance-usd',number(position?.balanceUsd));for(const[id,field]of [['coin-average-cost','averageCostUsd'],['coin-entry-price','entryPriceUsd'],['coin-unrealised','unrealisedUsd'],['coin-realized','realizedUsd'],['coin-total-return','totalReturnUsd']])metric(id,number(position?.[field]));metric('coin-unrealised-percent',hidden?'••••':percent(position?.unrealisedPercent));metric('coin-realized-percent',hidden?'••••':percent(position?.realizedPercent));for(const[id,field]of [['coin-unrealised','unrealisedUsd'],['coin-unrealised-percent','unrealisedPercent'],['coin-realized','realizedUsd'],['coin-realized-percent','realizedPercent'],['coin-total-return','totalReturnUsd']])setDirection($(id),hidden?null:position?.[field]);setDirection($('coin-balance-usd'),hidden?null:position?.unrealisedUsd);}
function tradingViewLink(links=[]){
 const anchor=$('coin-tradingview');
 const supplied=links.find(link=>link.label==='TradingView');let url=safeLink(supplied?.url);
 if(url&&!['www.tradingview.com','tradingview.com'].includes(new URL(url).hostname))url=null;
 // Resolve by canonical listing identity, never by a potentially duplicated ticker.
 const known={'/currencies/ethereum/':'BITSTAMP:ETHUSD','/currencies/bitcoin/':'BITSTAMP:BTCUSD'};
 const listing=safeLink(token?.url);const identity=listing?new URL(listing):null;
 const symbol=identity?.hostname==='coinmarketcap.com'?known[identity.pathname]:null;
 if(!url&&symbol)url='https://www.tradingview.com/chart/?symbol='+encodeURIComponent(symbol);
 anchor.hidden=false;
 if(url){anchor.href=url;anchor.removeAttribute('aria-disabled');}
 else{anchor.removeAttribute('href');anchor.setAttribute('aria-disabled','true');}
 const label=url?'Open '+token.name+' chart on TradingView':'TradingView chart not mapped for '+token.name;
 anchor.title=label;anchor.setAttribute('aria-label',label);
}
function priceAxis(min,max,bounds){
 const axis=$('coin-price-axis');axis.replaceChildren();
 const levels=max===min?[{value:min,y:(bounds.top+bounds.bottom)/2}]:Array.from({length:5},(_,i)=>({value:max-(max-min)*i/4,y:bounds.top+i*(bounds.bottom-bounds.top)/4}));
 for(const level of levels){
  const line=document.createElementNS('http://www.w3.org/2000/svg','path');line.setAttribute('class','coin-chart-grid');line.setAttribute('d','M'+bounds.left+' '+level.y+'H'+bounds.right);
  const label=document.createElementNS('http://www.w3.org/2000/svg','text');label.setAttribute('x',bounds.right+8);label.setAttribute('y',level.y);label.setAttribute('dominant-baseline','middle');
  label.textContent=level.value>0&&level.value<.000001?'$'+level.value.toExponential(3):new Intl.NumberFormat(undefined,{style:'currency',currency:'USD',maximumFractionDigits:level.value<1?8:2,notation:level.value>=1e7?'compact':'standard'}).format(level.value);
  axis.append(line,label);
 }
}
function clear(){previousStatistics.clear();for(const id of ['coin-market-cap','coin-fdv','coin-volume','coin-high','coin-low'])setDirection($(id),null);for(const id of ['coin-chart-line','coin-chart-dot','coin-price-change','coin-price','coin-chart-readout'])setDirection($(id),null);$('coin-price-axis').replaceChildren();$('coin-tradingview').hidden=true;$('coin-tradingview').removeAttribute('href');resetContractCopy();$('copy-coin-contract').hidden=true;prices=[];plot=[];position=null;renderPosition();for(const id of ['coin-market-cap','coin-fdv','coin-volume','coin-high','coin-low'])metric(id,'—');metric('coin-chart-readout','');metric('coin-chart-from','');metric('coin-chart-to','');metric('coin-chart-source','');metric('coin-price-change','—');metric('coin-data-notes','');metric('coin-about','');$('coin-about-panel').hidden=true;$('coin-networks').replaceChildren();$('coin-links').replaceChildren();$('coin-chart-line').setAttribute('d','');$('coin-chart-cursor').toggleAttribute('hidden',true);$('coin-chart-dot').toggleAttribute('hidden',true);$('coin-chart-empty').hidden=false;$('coin-chart-empty').textContent='Loading price history…';$('coin-more-menu').hidden=true;$('coin-more').setAttribute('aria-expanded','false');}
function chart(rows){const bounds=chartBounds();prices=[...new Map(rows.filter(p=>Number.isFinite(p.at)&&Number.isFinite(p.price)&&p.price>0).map(p=>[p.at,p])).values()].sort((a,b)=>a.at-b.at);plot=[];$('coin-price-axis').replaceChildren();const path=$('coin-chart-line');for(const id of ['coin-chart-line','coin-chart-dot','coin-price-change','coin-price','coin-chart-readout'])setDirection($(id),seriesChange(prices,'price'));if(prices.length<2){path.setAttribute('d','');$('coin-chart-empty').textContent='Price history unavailable for this range.';$('coin-chart-empty').hidden=false;return;}
 const min=Math.min(...prices.map(p=>p.price)),max=Math.max(...prices.map(p=>p.price)),first=prices[0],last=prices.at(-1),span=last.at-first.at;if(span<=0)return;priceAxis(min,max,bounds);
 plot=prices.map(p=>({x:bounds.left+(p.at-first.at)/span*(bounds.right-bounds.left),y:max===min?(bounds.top+bounds.bottom)/2:bounds.bottom-(p.price-min)/(max-min)*(bounds.bottom-bounds.top)}));path.setAttribute('d',plot.map((p,i)=>(i?'L':'M')+p.x.toFixed(2)+' '+p.y.toFixed(2)).join(' '));$('coin-chart-empty').hidden=true;metric('coin-chart-from',new Date(first.at).toLocaleDateString());metric('coin-chart-to',new Date(last.at).toLocaleDateString());const change=last.price-first.price;metric('coin-price-change',(change>0?'+':'')+usd(change)+' · '+percent(first.price>0?change/first.price*100:null)+' · price change');metric('coin-chart-readout',usd(last.price)+' · '+new Date(last.at).toLocaleString());$('coin-chart-svg').setAttribute('aria-label',token.name+' USD price history, '+range+', '+prices.length+' observations');}
function showPoint(index){if(!plot.length)return;hoverIndex=Math.max(0,Math.min(plot.length-1,index));const point=plot[hoverIndex];$('coin-chart-cursor').setAttribute('x1',point.x);$('coin-chart-cursor').setAttribute('x2',point.x);$('coin-chart-cursor').toggleAttribute('hidden',false);$('coin-chart-dot').setAttribute('cx',point.x);$('coin-chart-dot').setAttribute('cy',point.y);$('coin-chart-dot').toggleAttribute('hidden',false);metric('coin-chart-readout',usd(prices[hoverIndex].price)+' · '+new Date(prices[hoverIndex].at).toLocaleString());}
$('coin-chart-svg').addEventListener('pointermove',event=>{if(!plot.length)return;const rect=event.currentTarget.getBoundingClientRect(),x=(event.clientX-rect.left)/rect.width*chartWidth;let nearest=0;for(let i=1;i<plot.length;i++)if(Math.abs(plot[i].x-x)<Math.abs(plot[nearest].x-x))nearest=i;showPoint(nearest);});
$('coin-chart-svg').addEventListener('pointerleave',()=>{$('coin-chart-cursor').toggleAttribute('hidden',true);$('coin-chart-dot').toggleAttribute('hidden',true);});$('coin-chart-svg').addEventListener('keydown',event=>{if(event.key==='ArrowRight'||event.key==='ArrowLeft'){event.preventDefault();showPoint(hoverIndex+(event.key==='ArrowRight'?1:-1));}});
function networkEmptyState(){
 const container=$('coin-networks');
 let message=container.querySelector('[data-network-empty]');
 if(!message){message=document.createElement('span');message.dataset.networkEmpty='';message.className='muted';container.append(message);}
 message.textContent=container.querySelector('[data-network]')?'Network logos unavailable.':'Network not published.';
 message.hidden=!!container.querySelector('[data-network]:not([hidden])');
}
function networkIcon(row,raw){
 const path=iconUrl(raw);if(!path)return;
 const image=document.createElement('img');image.src=path;image.alt='';image.width=20;image.height=20;image.loading='lazy';
 image.addEventListener('error',()=>{image.remove();row.hidden=true;networkEmptyState();});
 row.append(image);row.hidden=false;
}
async function fillNetworkIcons(key){
 if(!networkMetadata)networkMetadata=fetch('/market/networks',{credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(25000)}).then(async response=>{if(!response.ok)throw Error();const rows=await response.json();return Array.isArray(rows)?rows:[];}).catch(()=>{networkMetadata=null;return [];});
 const metadata=await networkMetadata;if(!dialog.open||token?.detailKey!==key)return;
 for(const row of $('coin-networks').querySelectorAll('[data-network]')){if(row.querySelector('img'))continue;const entry=metadata.find(item=>item.id===row.dataset.network);networkIcon(row,entry?.icon);}networkEmptyState();
}
function renderStatistics(data){for(const[id,field]of [['coin-price','priceUsd'],['coin-market-cap','marketCapUsd'],['coin-fdv','fullyDilutedValuationUsd'],['coin-volume','volume24hUsd'],['coin-high','high52wUsd'],['coin-low','low52wUsd']]){const value=data[field],valid=typeof value==='number'&&Number.isFinite(value);if(!valid){setDirection($(id),null);previousStatistics.delete(id);continue;}metric(id,usd(value));if(previousStatistics.has(id))setDirection($(id),value-previousStatistics.get(id));else if(id==='coin-price')setDirection($(id),seriesChange(prices,'price'));previousStatistics.set(id,value);}}
function render(data,drawChart=true){tradingViewLink(data.links??[]);renderStatistics(data);for(const[id,field]of [['coin-high','high52wUsd'],['coin-low','low52wUsd']])metric(id,usd(data[field]));if(drawChart){chart(data.prices??[]);metric('coin-chart-source',data.chartSource||'Market history source unavailable');}metric('coin-data-notes',(data.notes??[]).join(' '));metric('coin-detail-status','Market snapshot refreshed '+new Date(data.observedAt).toLocaleTimeString()+'. USD values.');
 const networks=$('coin-networks');networks.replaceChildren();
 const seen=new Set();
 for(const network of data.networks??[]){
  if(seen.has(network.id))continue;seen.add(network.id);
  const row=document.createElement('div');row.dataset.network=network.id;row.hidden=true;
  row.setAttribute('role','img');row.setAttribute('aria-label',network.name);row.title=network.name;
  networks.append(row);networkIcon(row,network.icon);
 }
 networkEmptyState();if(networks.querySelector('[data-network][hidden]'))void fillNetworkIcons(token.detailKey);
 const links=$('coin-links');links.replaceChildren();for(const label of ['Explorer','Website','Twitter']){const item=(data.links??[]).find(link=>link.label===label),url=safeLink(item?.url);const element=document.createElement(url?'a':'span');element.textContent=label;if(url){element.href=url;element.target='_blank';element.rel='noopener noreferrer';}else{element.className='muted';element.title='Link not published by the data provider';}links.append(element);}
 if(data.description){metric('coin-about',data.description);$('coin-about-panel').hidden=false;}}
async function refresh(){if(!dialog.open||!token||document.hidden)return;controller?.abort();const current=++generation;const request=new AbortController();controller=request;metric('coin-detail-status','Loading token data…');
 if(!token.detailKey){$('coin-chart-empty').textContent='Token reference expired. Refresh the market listing and reopen this coin.';metric('coin-detail-status','Refresh listings to load a current token reference.');return;}
 clearTimeout(historyRetry);historyRetry=null;const activeToken=token,activeRange=range;let metadataComplete=false,retries=0;
 const showHistory=data=>{if(current!==generation||!dialog.open)return;if(Number.isFinite(data.retryAfterSeconds)&&data.retryAfterSeconds>0&&retries<3&&historyRetry===null){historyRetry=setTimeout(()=>{historyRetry=null;if(current!==generation||!dialog.open||document.hidden)return;retries++;void historyReader.load(activeToken,activeRange).then(showHistory).catch(()=>{});},Math.max(6,Math.min(61,data.retryAfterSeconds))*1000);}if(data.prices.length>=2||!plot.length){chart(data.prices);metric('coin-chart-source',(data.chartSource||'Market history source unavailable')+(data.notes?.find(note=>note.startsWith('All displays'))?' · '+data.notes.find(note=>note.startsWith('All displays')):''));metric('coin-data-notes',(data.notes??[]).join(' '));}metric('coin-detail-status',data.prices.length>=2?(metadataComplete?'Price history refreshed '+new Date(data.observedAt||Date.now()).toLocaleTimeString()+'.':'Chart ready · updating token statistics…'):data.retryAfterSeconds?'Price provider temporarily unavailable. Retrying automatically…':'No published history for this range.');if(data.prices.length<2&&data.retryAfterSeconds&&!plot.length)$('coin-chart-empty').textContent='Retrying price history automatically…';};
 const cachedStatistics=dataReader.peek(activeToken);if(cachedStatistics)renderStatistics(cachedStatistics);
 void dataReader.load(activeToken).then(data=>{if(current===generation&&dialog.open)renderStatistics(data);}).catch(()=>{});
 const cached=historyReader.peek(activeToken,activeRange);if(cached)showHistory(cached);
 void historyReader.load(activeToken,activeRange).then(showHistory).catch(error=>{if(current===generation&&dialog.open&&!plot.length){$('coin-chart-empty').hidden=false;$('coin-chart-empty').textContent=error.message;}});
 const cachedDetails=dataReader.peek(activeToken,'details');if(cachedDetails)render(cachedDetails,false);
 try{const data=await dataReader.load(activeToken,'details');if(current!==generation||!dialog.open)return;if(!Array.isArray(data.prices))throw Error('Invalid coin details.');metadataComplete=true;render(data,false);if(!plot.length&&data.prices.length>=2){chart(data.prices);metric('coin-chart-source',data.chartSource||'Market history source unavailable');}}catch(error){if(current===generation&&dialog.open){metric('coin-detail-status',error.message);if(!plot.length)$('coin-chart-empty').textContent='Price history unavailable.';}}
}
function retirePosition(){
 const request=positionRequest;positionRequest=null;request?.abort();
 position=null;renderPosition();
}
async function accountPosition(){
 retirePosition();
 if(previewMode||!positionAccountAvailable){
  metric('coin-position-status','Sign in with a provisioned wallet to load your token balance and purchase history.');
  return;
 }
 if(!dialog.open||!token?.detailKey){metric('coin-position-status','Account position unavailable.');return;}
 metric('coin-position-status','Loading account position…');
 const request=new AbortController();positionRequest=request;
 try{
  const data=await walletRequest('/auth/web/coin-position',{key:token.detailKey},{signal:request.signal});
  if(positionRequest!==request||!dialog.open)return;
  position=data;renderPosition();metric('coin-position-status',data.message||'');
 }catch(error){if(positionRequest===request&&dialog.open)metric('coin-position-status',error.message);}
 finally{if(positionRequest===request)positionRequest=null;}
}
for(const event of ['imortal-account-access-lost','imortal-session-ended','pagehide'])window.addEventListener(event,()=>{
 positionAccountAvailable=false;retirePosition();
 metric('coin-position-status','Account position requires fresh account verification.');
});
window.addEventListener('imortal-account-loaded',()=>{
 positionAccountAvailable=true;
 if(dialog.open&&token)void accountPosition();
});
window.addEventListener('imortal-coin-detail-open',event=>{controller?.abort();retirePosition();token=event.detail;if(!token?.name)return;range='1d';generation++;clear();metric('coin-title',token.name);metric('coin-symbol',token.symbol+' · '+(sourceNames[token.source]??token.source));metric('coin-contract',token.address?shortAddress(token.address)+' · '+(token.contractStatus==='confirmed'?'Confirmed by CoinGecko':'Source-reported · unverified'):'Native asset / contract not published');$('copy-coin-contract').hidden=!token.address;metric('coin-price',usd(token.priceUsd));$('coin-logo').hidden=true;const image=iconUrl(token.icon);if(image){$('coin-logo').src=image;$('coin-logo').hidden=false;}$('coin-logo').onerror=()=>{$('coin-logo').hidden=true;};for(const button of document.querySelectorAll('[data-coin-range]'))button.setAttribute('aria-pressed',String(button.dataset.coinRange===range));tradingViewLink();if(!dialog.open)dialog.showModal();$('coin-scroll')?.scrollTo?.({top:0,behavior:'instant'});void refresh();void accountPosition();clearInterval(timer);timer=setInterval(()=>{if(!document.hidden){void refresh();void accountPosition();}},60000);});
for(const button of document.querySelectorAll('[data-coin-range]'))button.addEventListener('click',()=>{range=button.dataset.coinRange;for(const item of document.querySelectorAll('[data-coin-range]'))item.setAttribute('aria-pressed',String(item===button));chart([]);$('coin-chart-empty').textContent='Loading '+(range==='all'?'All':range.toUpperCase())+' price history…';metric('coin-chart-from','');metric('coin-chart-to','');$('coin-chart-cursor').toggleAttribute('hidden',true);$('coin-chart-dot').toggleAttribute('hidden',true);metric('coin-price-change','—');metric('coin-chart-readout','');void refresh();});
$('coin-more').addEventListener('click',()=>{const open=$('coin-more-menu').hidden;$('coin-more-menu').hidden=!open;$('coin-more').setAttribute('aria-expanded',String(open));});
for(const button of document.querySelectorAll('[data-coin-action]'))button.addEventListener('click',()=>{if(!token)return;const selected=token;dialog.close();window.dispatchEvent(new CustomEvent('imortal-market-token-action',{detail:{action:button.dataset.coinAction,token:selected}}));});
dialog.addEventListener('keydown',event=>{if(event.key==='Escape'&&!$('coin-more-menu').hidden){event.preventDefault();event.stopPropagation();$('coin-more-menu').hidden=true;$('coin-more').setAttribute('aria-expanded','false');}});dialog.addEventListener('click',event=>{if(!event.target.closest('.coin-more-wrap')){$('coin-more-menu').hidden=true;$('coin-more').setAttribute('aria-expanded','false');}});
dialog.addEventListener('close',()=>{clearTimeout(historyRetry);historyRetry=null;generation++;controller?.abort();clearInterval(timer);retirePosition();token=null;clear();});window.addEventListener('pagehide',()=>{generation++;controller?.abort();clearInterval(timer);});document.addEventListener('visibilitychange',()=>{if(document.hidden){generation++;controller?.abort();}else if(dialog.open)void refresh();});window.addEventListener('imortal-preferences-change',renderPosition);

// Re-layout cached observations only; resizing never refetches market data.
function resizeChart(){if(!dialog.open)return;const rect=$('coin-chart-svg').getBoundingClientRect();if(rect.width>0&&rect.height>0&&(rect.width!==chartWidth||rect.height!==chartHeight)){if(prices.length)chart(prices);else chartBounds();$('coin-chart-cursor').toggleAttribute('hidden',true);$('coin-chart-dot').toggleAttribute('hidden',true);}}
if(typeof ResizeObserver!=='undefined'){const observer=new ResizeObserver(resizeChart);observer.observe($('coin-chart-svg'));}else window.addEventListener('resize',resizeChart);
