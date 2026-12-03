import{bindBankrKeyboard}from'./bankr-keyboard.mjs';
// Input editing only. Done never submits, authenticates or approves recovery.
const bound=new WeakSet();
function mount(){
 const fields=[...document.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=file]):not([type=button]):not([type=submit]),textarea')];
 const groups=new Map();for(const field of fields){if(bound.has(field)||!field.closest('#login-form,#register-form,#verify-form,#account-recovery-dialog'))continue;const host=field.closest('dialog')||document.body;const list=groups.get(host)||[];list.push(field);groups.set(host,list);bound.add(field);}
 for(const[host,inputs]of groups){let panel=host;if(host===document.body){panel=document.createElement('section');panel.open=true;panel.className='auth-typing-host';document.body.append(panel);}else host.classList.add('auth-typing-host');
 bindBankrKeyboard({dialog:panel,input:inputs[0],inputs,log:host,scrollArea:host===document.body?document:host,submitLabel:'Done',pinToBottom:false,emulate:true,forceOnscreen:true,mobileOnly:true});
 }
}
mount();new MutationObserver(mount).observe(document.body,{childList:true,subtree:true});
