// Presentation only: keyboard input still passes through the chat's existing submission and biometric review.
export function bindBankrKeyboard({dialog,input,log,emulate=false,view=window,scrollArea=null,submitLabel="Send",pinToBottom=true,inputs=[input],forceOnscreen=false,mobileOnly=false}){
 const doc=dialog.ownerDocument,viewport=view.visualViewport,frame=callback=>view.requestAnimationFrame?view.requestAnimationFrame(callback):view.setTimeout(callback,0);
 const originalModes=new Map(inputs.map(field=>[field,field.getAttribute('inputmode')]));
 const mobileQuery=view.matchMedia?.('(max-width:650px)'),isMobile=()=>!mobileOnly||(mobileQuery?mobileQuery.matches:view.innerWidth<=650);
 function syncInputModes(){for(const field of inputs){const mode=originalModes.get(field);if(forceOnscreen&&isMobile())field.inputMode='none';else if(mode===null)field.removeAttribute('inputmode');else field.setAttribute('inputmode',mode);}}
 syncInputModes();
 // Suppress the platform keyboard before a pointer focuses a custom-pad field.
 // Restore readonly immediately: native required/pattern validation stays intact.
 function pointerFocus(event){
  if(!forceOnscreen||!emulate||!isMobile()||event.currentTarget.disabled||event.currentTarget.readOnly)return;
  const field=event.currentTarget;event.preventDefault();field.readOnly=true;
  try{field.focus({preventScroll:true});focus({currentTarget:field});}finally{field.readOnly=false;}
 }
 let numericDraft='';
 const digitsOnly=()=>originalModes.get(input)==='numeric';
 const numeric=()=>input.type==='number'||input.id==='sell-amount'||digitsOnly();
 function replace(text,start,end){if(input.selectionStart===null)input.value=input.value.slice(0,start)+text+input.value.slice(end);else input.setRangeText(text,start,end,'end');}
 let keyboard=null,expanded=false,shift=false,numbers=false,pendingFrame=null;
 const coarse=()=>view.matchMedia?.('(pointer:coarse)').matches??false;
 const shouldEmulate=()=>emulate&&isMobile()&&(forceOnscreen||!coarse());
 function layout(){
  if(!dialog.open)return;
  const atBottom=log.scrollHeight-log.scrollTop-log.clientHeight<48,gap=6;
  dialog.classList.add('bankr-keyboard-aware');
  const height=Math.max(0,viewport?.height??view.innerHeight);
  dialog.style.setProperty('--bankr-viewport-top',((viewport?.offsetTop??0)+gap)+'px');
  dialog.style.setProperty('--bankr-viewport-height',Math.max(0,height-gap*2)+'px');
  if(pinToBottom&&atBottom)frame(()=>{if(dialog.open)log.scrollTop=log.scrollHeight;});
 }
 function schedule(){if(pendingFrame!==null)return;pendingFrame=frame(()=>{pendingFrame=null;layout();});}
 function toggle(show){
  expanded=Boolean(show&&shouldEmulate()&&dialog.open);
  if(keyboard){keyboard.classList.toggle('is-open',expanded);keyboard.setAttribute('aria-hidden',String(!expanded));keyboard.inert=!expanded;}
  dialog.classList.toggle('bankr-keyboard-open',expanded);schedule();
 }
 function write(text){
  if(input.disabled||input.readOnly||!dialog.open)return;
  const start=input.selectionStart??input.value.length,end=input.selectionEnd??start;
  if(digitsOnly()&&!/^\d*$/.test(text))return;
  if(input.maxLength>=0&&input.value.length-(end-start)+text.length>input.maxLength)return;
  if(input.type==='number'){const normalized=numericDraft.endsWith('.')?numericDraft.slice(0,-1):numericDraft;if(normalized!==input.value)numericDraft=input.value;const next=numericDraft+text;if(!/^\d*(?:\.\d*)?$/.test(next))return;numericDraft=next;input.value=next.endsWith('.')?next.slice(0,-1):next;}else replace(text,start,end);input.dispatchEvent(new view.Event('input',{bubbles:true}));input.focus({preventScroll:true});
 }
 function erase(){
  if(input.disabled||input.readOnly||!dialog.open)return;const end=input.selectionEnd??input.value.length;let start=input.selectionStart??end;
  if(start===end&&start>0){
   const before=input.value.slice(0,start);
   if(view.Intl?.Segmenter){const segments=[...new view.Intl.Segmenter(undefined,{granularity:'grapheme'}).segment(before)];start=segments.at(-1)?.index??0;}
   else start-=Array.from(before).at(-1)?.length??1;
  }
  if(input.type==='number'){const normalized=numericDraft.endsWith('.')?numericDraft.slice(0,-1):numericDraft;if(normalized!==input.value)numericDraft=input.value;numericDraft=numericDraft.slice(0,-1);input.value=numericDraft.endsWith('.')?numericDraft.slice(0,-1):numericDraft;}else replace('',start,end);input.dispatchEvent(new view.Event('input',{bubbles:true}));input.focus({preventScroll:true});
 }
 function key(label,action,wide=false){
  const button=doc.createElement('button');button.type='button';button.className='bankr-key'+(wide?' bankr-key-wide':'');button.textContent=label;
  button.setAttribute('aria-label',label==='⌫'?'Delete last character':label==='⇧'?'Shift':label==='↓'?'Hide keyboard':label);
  button.addEventListener('pointerdown',event=>event.preventDefault());button.addEventListener('click',action);return button;
 }
 function draw(){
  const keys=keyboard.querySelector('.bankr-keyboard-keys');keys.replaceChildren();keyboard.classList.toggle('is-numeric',numeric());
  if(numeric()){
   const grid=doc.createElement('div');grid.className='bankr-number-grid';
   for(const value of ['1','2','3','4','5','6','7','8','9','.','0']){const button=key(value,()=>write(value));if(digitsOnly()&&value==='.')button.disabled=true;grid.append(button);}
   grid.append(key('⌫',erase));
   const actions=doc.createElement('div');actions.className='bankr-number-actions';const done=key('Done',dismiss,true);done.classList.add('bankr-key-send');actions.append(done,key('↓',dismiss,true));keys.append(grid,actions);return;
  }
  const rows=numeric()?[['1','2','3'],['4','5','6'],['7','8','9','0','.']]:numbers?[['1','2','3','4','5','6','7','8','9','0'],['@','#','$','&','*','(',')','-','+'],['_','=','.',',','?','!','/',':',';','\"',"'",'%', '[',']','{','}','<','>','~','`','|','\\','^']]:['qwertyuiop'.split(''),'asdfghjkl'.split(''),'zxcvbnm'.split('')];
  const fittedRows=numbers?rows.flatMap(row=>Array.from({length:Math.ceil(row.length/10)},(_,i)=>row.slice(i*10,i*10+10))):rows;
  for(const [i,letters] of fittedRows.entries()){
   const row=doc.createElement('div');row.className='bankr-key-row';
   if(i===2&&!numbers&&!numeric()){const button=key('⇧',()=>{shift=!shift;draw();},true);button.setAttribute('aria-pressed',String(shift));row.append(button);}
   for(const letter of letters){const value=!numbers&&shift?letter.toUpperCase():letter;row.append(key(value,()=>{write(value);if(shift){shift=false;draw();}}));}
   if(i===2)row.append(key('⌫',erase,true));keys.append(row);
  }
  const bottom=doc.createElement('div');bottom.className='bankr-key-row';bottom.append(key(numbers?'ABC':'?123',()=>{numbers=!numbers;shift=false;draw();},true),key('Space',()=>write(' '),true),key(submitLabel,()=>{if(submitLabel==='Done')dismiss();else if(!input.disabled&&input.value.trim())input.form?.requestSubmit();},true),key('↓',()=>{input.blur();toggle(false);},true));bottom.children[1].classList.add('bankr-key-space');bottom.children[2].classList.add('bankr-key-send');if(numeric()){bottom.children[0].hidden=true;bottom.children[1].hidden=true;}keys.append(bottom);
 }
 if(emulate){
  keyboard=doc.createElement('section');keyboard.className='bankr-keyboard';keyboard.setAttribute('aria-label','On-screen typing keyboard');keyboard.setAttribute('aria-hidden','true');keyboard.inert=true;
  const inner=doc.createElement('div'),keys=doc.createElement('div');inner.className='bankr-keyboard-inner';keys.className='bankr-keyboard-keys';inner.append(keys);keyboard.append(inner);dialog.append(keyboard);draw();
 }
 function focus(event){if(event?.currentTarget){const changed=input!==event.currentTarget;input=event.currentTarget;if(changed){shift=false;numbers=false;}numericDraft=input.type==='number'?input.value:'';if(keyboard)draw();}toggle(true);schedule();if(!pinToBottom)view.setTimeout(()=>{if(dialog.open&&doc.activeElement===input)input.scrollIntoView?.({block:'nearest',behavior:'smooth'});},240);}
 function blur(){view.setTimeout(()=>{if(!keyboard?.contains(doc.activeElement)&&doc.activeElement!==input)toggle(false);},0);}
 function dismiss(){if(doc.activeElement===input)input.blur();toggle(false);}
 function scrollDismiss(){if(!mobileOnly||shouldEmulate())dismiss();}
 scrollArea?.addEventListener('wheel',scrollDismiss,{passive:true});scrollArea?.addEventListener('touchmove',scrollDismiss,{passive:true});
 function modeChanged(){syncInputModes();if(!shouldEmulate())toggle(false);else if(inputs.includes(doc.activeElement))focus({currentTarget:doc.activeElement});}
 mobileQuery?.addEventListener?.('change',modeChanged);
 function close(){numericDraft='';toggle(false);dialog.classList.remove('bankr-keyboard-aware');dialog.style.removeProperty('--bankr-viewport-top');dialog.style.removeProperty('--bankr-viewport-height');}
 for(const field of inputs){field.addEventListener('pointerdown',pointerFocus);field.addEventListener('focus',focus);field.addEventListener('blur',blur);}dialog.addEventListener('close',close);
 viewport?.addEventListener('resize',schedule);viewport?.addEventListener('scroll',schedule);view.addEventListener('resize',schedule);
 const observer=new view.MutationObserver(()=>{if(dialog.open)schedule();});observer.observe(dialog,{attributes:true,attributeFilter:['open']});
 return ()=>{mobileQuery?.removeEventListener?.('change',modeChanged);scrollArea?.removeEventListener('wheel',scrollDismiss);scrollArea?.removeEventListener('touchmove',scrollDismiss);observer.disconnect();for(const field of inputs){field.removeEventListener('pointerdown',pointerFocus);field.removeEventListener('focus',focus);field.removeEventListener('blur',blur);const mode=originalModes.get(field);if(mode===null)field.removeAttribute('inputmode');else field.setAttribute('inputmode',mode);}dialog.removeEventListener('close',close);viewport?.removeEventListener('resize',schedule);viewport?.removeEventListener('scroll',schedule);view.removeEventListener('resize',schedule);keyboard?.remove();close();};
}
