import {bindBankrKeyboard} from './bankr-keyboard.mjs?v=mobile-only-pads-20261015';
// These pads only edit fields. Done never approves or submits a financial action.
for(const id of ['swap-dialog','transaction-dialog']){
 const dialog=document.getElementById(id),inputs=[...dialog.querySelectorAll('input:not([readonly]):not([type=hidden]):not([type=checkbox])')];
 const content=document.createElement('div');content.className='wallet-typing-content';content.append(...dialog.childNodes);dialog.append(content);dialog.classList.add('wallet-typing-dialog');
 bindBankrKeyboard({dialog,input:inputs[0],inputs,log:content,scrollArea:content,submitLabel:'Done',pinToBottom:false,emulate:true,forceOnscreen:true,mobileOnly:true});
}
const input=document.getElementById('token-search-input'),panel=document.createElement('section');panel.id='wallet-typing-pad';panel.open=true;panel.setAttribute('aria-label','Token search typing pad');document.body.append(panel);
bindBankrKeyboard({dialog:panel,input,log:document.getElementById('tokens-list'),scrollArea:document,submitLabel:'Done',pinToBottom:false,emulate:true,forceOnscreen:true,mobileOnly:true});
new MutationObserver(()=>{if(input.hidden)input.blur();}).observe(input,{attributes:true,attributeFilter:['hidden']});
