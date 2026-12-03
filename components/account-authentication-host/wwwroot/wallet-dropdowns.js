// Keep the original selects as the form's source of truth, including dynamic tokens/networks.
const enhanced=new Map();
function enhance(select){
 if(enhanced.has(select)||select.hasAttribute('data-search-only'))return;
 const host=document.createElement('div'),trigger=document.createElement('button'),list=document.createElement('div');
 host.className='wallet-dropdown';trigger.type='button';trigger.className='wallet-dropdown-trigger';
 list.id=select.id+'-options';list.className='wallet-dropdown-options';list.hidden=true;list.setAttribute('role','listbox');
 const label=select.getAttribute('aria-label')||document.querySelector(`label[for="${select.id}"]`)?.textContent||'Choose an option';
 trigger.setAttribute('aria-label',label);trigger.setAttribute('aria-haspopup','listbox');trigger.setAttribute('aria-expanded','false');trigger.setAttribute('aria-controls',list.id);
 list.setAttribute('aria-label',label);
 select.before(host);host.append(select,trigger,list);select.hidden=true;
 let active=-1,typed='',typedAt=0;
 const options=()=>Array.from(select.options);
 const enabled=()=>options().map((option,index)=>!option.disabled&&!option.hidden?index:-1).filter(index=>index>=0);
 function close(focus=false){list.hidden=true;trigger.setAttribute('aria-expanded','false');if(focus)trigger.focus();}
 function sync(){trigger.textContent=select.options[select.selectedIndex]?.textContent||'Choose an option';trigger.disabled=select.disabled||!options().length;if(!list.hidden)render();}
 function render(){
  const focused=list.contains(document.activeElement)?document.activeElement.dataset.optionIndex:null;
  list.replaceChildren();options().forEach((option,index)=>{
   if(option.hidden)return;
   const button=document.createElement('button');button.type='button';button.className='wallet-dropdown-option';button.textContent=option.textContent;button.setAttribute('role','option');button.setAttribute('aria-selected',String(index===select.selectedIndex));button.disabled=option.disabled;button.tabIndex=-1;
   button.dataset.optionIndex=index;
   button.addEventListener('click',()=>{select.selectedIndex=index;select.dispatchEvent(new Event('input',{bubbles:true}));select.dispatchEvent(new Event('change',{bubbles:true}));sync();close(true);});
   list.append(button);
  });
  if(focused!==null)list.querySelector(`[data-option-index="${focused}"]`)?.focus();
 }
 function focusOption(index){active=index;list.querySelector(`[data-option-index="${index}"]`)?.focus();}
 function open(){if(trigger.disabled)return;document.dispatchEvent(new CustomEvent('imortal-dropdown-open',{detail:host}));render();list.hidden=false;trigger.setAttribute('aria-expanded','true');const available=enabled();focusOption(available.includes(select.selectedIndex)?select.selectedIndex:available[0]);}
 trigger.addEventListener('click',()=>list.hidden?open():close());
 host.addEventListener('keydown',event=>{
  if(event.key==='Escape'&&!list.hidden){event.preventDefault();event.stopPropagation();close(true);return;}
  if(event.key==='Tab'){close();return;}
  if(['ArrowDown','ArrowUp','Home','End'].includes(event.key)){
   event.preventDefault();const wasClosed=list.hidden;if(wasClosed)open();const available=enabled();if(!available.length)return;
   let index=available.indexOf(active);if(event.key==='Home')index=0;else if(event.key==='End')index=available.length-1;else if(!wasClosed)index=(index+(event.key==='ArrowDown'?1:-1)+available.length)%available.length;
   focusOption(available[Math.max(0,index)]);return;
  }
  if(event.key.length===1&&!event.ctrlKey&&!event.metaKey&&!event.altKey&&event.key!==' '){
   event.preventDefault();if(list.hidden)open();const now=Date.now();typed=now-typedAt>700?event.key:typed+event.key;typedAt=now;const index=enabled().find(index=>options()[index].textContent.toLocaleLowerCase().startsWith(typed.toLocaleLowerCase()));if(index!==undefined)focusOption(index);
  }
 });
 select.addEventListener('change',sync);
 const form=select.form,onReset=()=>queueMicrotask(()=>{close();sync();});form?.addEventListener('reset',onReset);
 const dialog=select.closest('dialog'),onDialogClose=()=>close();dialog?.addEventListener('close',onDialogClose);
 const fieldLabel=document.querySelector(`label[for="${select.id}"]`),onLabel=event=>{event.preventDefault();trigger.focus();};fieldLabel?.addEventListener('click',onLabel);
 const onDocumentClick=event=>{if(!host.contains(event.target))close();queueMicrotask(sync);};
 document.addEventListener('click',onDocumentClick);
 const onOtherOpen=event=>{if(event.detail!==host)close();};
 document.addEventListener('imortal-dropdown-open',onOtherOpen);
 const observer=new MutationObserver(sync);observer.observe(select,{childList:true,subtree:true,attributes:true,attributeFilter:['disabled','hidden','selected','label','value'],characterData:true});
 enhanced.set(select,()=>{observer.disconnect();document.removeEventListener('click',onDocumentClick);document.removeEventListener('imortal-dropdown-open',onOtherOpen);form?.removeEventListener('reset',onReset);dialog?.removeEventListener('close',onDialogClose);fieldLabel?.removeEventListener('click',onLabel);});
 sync();
}
function enhanceAll(){
 for(const [select,dispose] of enhanced)if(!select.isConnected){dispose();enhanced.delete(select);}
 for(const select of document.querySelectorAll('body.wallet-redesign select'))enhance(select);
}
enhanceAll();
// Settings panels are cloned on demand; enhance them after their preferences are applied.
new MutationObserver(records=>{if(records.some(record=>[...record.addedNodes,...record.removedNodes].some(node=>node.nodeType===1&&(node.matches('select')||node.querySelector('select')))))enhanceAll();}).observe(document.body,{childList:true,subtree:true});

