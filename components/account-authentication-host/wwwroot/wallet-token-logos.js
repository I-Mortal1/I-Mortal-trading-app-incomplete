import {iconUrl} from './market-feed.mjs';
const defaults=new Set(['ETH','USDC','BTC','SOL','WETH','USDT','DAI','WBTC','UNI','LINK','AAVE','CRV','COMP']);
const fields=['sell-token','buy-token','transaction-asset','buy-crypto-asset'];
const state=new Map();
function render(){
 for(const id of fields){
  const select=document.getElementById(id),field=select?.closest('.asset-picker-field');if(!field)continue;
  const option=select.options[select.selectedIndex];const custom=option?.dataset.marketToken==='true';
  const source=iconUrl(option?.dataset.tokenIcon)||(!custom&&defaults.has(select.value)?'/images/ui/tokens/'+select.value+'.png':null);
  let row=state.get(id);if(!row){const image=document.createElement('img');image.className='selected-token-logo';image.width=22;image.height=22;image.hidden=true;image.addEventListener('error',()=>{image.hidden=true;});field.append(image);row={image,key:null};state.set(id,row);}
  const key=(source||'')+'|'+(option?.textContent||'');if(row.key===key)continue;row.key=key;
  row.image.alt=option?.textContent?option.textContent+' logo':'';row.image.hidden=!source;
  if(source)row.image.src=source;else row.image.removeAttribute('src');
 }
}
const schedule=()=>queueMicrotask(render);
for(const id of fields)document.getElementById(id)?.addEventListener('change',schedule);
document.addEventListener('click',schedule);window.addEventListener('imortal-token-picked',schedule);window.addEventListener('imortal-transaction-open',schedule);
new MutationObserver(records=>{if(records.some(record=>fields.includes(record.target.closest?.('select')?.id)||[...record.addedNodes].some(node=>node.nodeType===1&&(node.matches('select')||node.querySelector('select')))))schedule();}).observe(document.body,{childList:true,subtree:true,attributes:true,attributeFilter:['data-token-icon']});
render();
