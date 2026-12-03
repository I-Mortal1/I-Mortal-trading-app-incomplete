import {bindBankrKeyboard} from './bankr-keyboard.mjs';
export function mountWalletTokenSearch(doc=document){
const $=id=>doc.getElementById(id),control=$('token-search-control'),input=$('token-search-input'),toggle=$('token-search-toggle'),list=$('tokens-list'),status=$('token-search-status');
if(!control||control.dataset.searchMounted)return null;control.dataset.searchMounted='true';
const view=doc.defaultView,panel=doc.createElement('section');panel.className='wallet-token-typing-pad wallet-typing-dialog';panel.setAttribute('aria-label','Token search keyboard');panel.open=true;doc.body.append(panel);
const disposeKeyboard=bindBankrKeyboard({dialog:panel,input,log:list,scrollArea:doc,submitLabel:'Done',pinToBottom:false,emulate:true,forceOnscreen:true,view});
const hiddenBefore=new WeakMap();
function filter(){const query=input.value.trim().toLocaleLowerCase();const rows=Array.from(list.children).filter(row=>row.matches('[data-token-symbol],[data-token-name],[data-token-address],[data-token-id],[data-token-row],.token-row'));let matches=0;
 for(const row of rows){if(!hiddenBefore.has(row))hiddenBefore.set(row,row.hidden);const text=[row.dataset.tokenSymbol,row.dataset.tokenName,row.dataset.tokenAddress,row.textContent].filter(Boolean).join(' ').toLocaleLowerCase();const found=text.includes(query);row.hidden=hiddenBefore.get(row)||!found;if(!row.hidden)matches++;}
 status.hidden=!query;status.textContent=!query?'':rows.length===0?'No token holdings to search yet.':matches===0?'No matching tokens.':`${matches} matching token${matches===1?'':'s'}.`;
}
function setOpen(open,focus=false){control.classList.toggle('is-open',open);control.closest('.holdings-toolbar')?.classList.toggle('token-search-open',open);input.hidden=!open;toggle.setAttribute('aria-expanded',String(open));toggle.setAttribute('aria-label',open?'Close token search':'Search your tokens');if(open){$('tokens-tab').click();if(focus){input.readOnly=true;try{input.focus({preventScroll:true});}finally{input.readOnly=false;}}}else{input.value='';filter();panel.dispatchEvent(new view.Event('close'));if(focus)toggle.focus();}}
const click=()=>setOpen(toggle.getAttribute('aria-expanded')!=='true',true),key=event=>{if(event.key==='Escape'){event.preventDefault();setOpen(false,true);}},close=()=>setOpen(false);
toggle.addEventListener('click',click);input.addEventListener('input',filter);input.addEventListener('keydown',key);$('data-tab').addEventListener('click',close);
const observer=new view.MutationObserver(filter);observer.observe(list,{childList:true,subtree:true,characterData:true});
return {close,filter,destroy(){observer.disconnect();disposeKeyboard();panel.remove();toggle.removeEventListener('click',click);input.removeEventListener('input',filter);input.removeEventListener('keydown',key);$('data-tab').removeEventListener('click',close);delete control.dataset.searchMounted;}};
}
if(typeof document!=='undefined')mountWalletTokenSearch();
