import {loadNetworkDirectory,canonicalNetwork} from './network-directory.mjs';
let directory=[];const signatures=new WeakMap();
function expand(select){
 const originals=Array.from(select.options).filter(option=>!option.hasAttribute('data-directory-network'));
 const signature=JSON.stringify(originals.map(option=>[option.value,option.textContent,option.disabled]));
 // Asset changes rebuild the select, sometimes with identical original options.
 // A matching original signature does not mean directory options still exist.
 const originalIds=new Set(originals.map(option=>canonicalNetwork(option.value)));
 const expected=directory.filter(network=>!originalIds.has(network.id)).map(network=>network.id);
 const installed=Array.from(select.querySelectorAll('[data-directory-network]')).map(option=>option.value);
 if(signatures.get(select)===signature&&JSON.stringify(installed)===JSON.stringify(expected))return;
 signatures.set(select,signature);
 const previous=select.value,seen=new Set(originals.map(option=>canonicalNetwork(option.value)));
 for(const option of select.querySelectorAll('[data-directory-network]'))option.remove();
 for(const network of directory){
  if(seen.has(network.id))continue;seen.add(network.id);
  const option=document.createElement('option');option.value=network.id;option.textContent=network.name;option.dataset.directoryNetwork='';
  // Market-data coverage is not permission to route transactions on a chain.
  option.disabled=select.id==='exchange-network';
  option.title=select.id==='network'?'':'Network selection does not activate trading. A verified token deployment and native wallet/provider route are required.';select.append(option);
 }
 if(Array.from(select.options).some(option=>option.value===previous))select.value=previous;
}
function render(){if(!directory.length)return;for(const select of document.querySelectorAll('#swap-network,#transaction-network,#exchange-network,#network'))expand(select);}
loadNetworkDirectory().then(rows=>{directory=rows;render();}).catch(()=>{});
new MutationObserver(records=>{if(records.some(record=>record.target.closest?.('select')||[...record.addedNodes].some(node=>node.nodeType===1&&(node.matches('select')||node.querySelector('select')))))render();}).observe(document.body,{childList:true,subtree:true});
