// UI feedback only. Never reads keystrokes/values or authorizes native actions.
export function mountUIFeedback(doc=document,{nativeFeedback=null}={}){
 const view=doc.defaultView;if(!view||doc.documentElement.dataset.uiFeedback)return;
 doc.documentElement.dataset.uiFeedback='true';
 let context=null,activated=false,disposed=false,last=-Infinity;
 const mobile=()=>view.matchMedia?.('(pointer:coarse)').matches||view.innerWidth<=650;
 function pulse(kind){
  if(!mobile())return;
  try{if(typeof nativeFeedback?.emit==='function'){Promise.resolve(nativeFeedback.emit(kind)).catch(()=>{});return;}view.navigator.vibrate?.(kind==='key'?6:10);}catch{}
 }
 function tone(kind){
  try{
   const Audio=view.AudioContext||view.webkitAudioContext;if(!Audio)return;
   context??=new Audio();
   const play=()=>{if(disposed||doc.hidden||context.state!=='running')return;try{
    const start=context.currentTime,osc=context.createOscillator(),gain=context.createGain(),key=kind==='key',duration=key ? 0.018 : 0.055;
    osc.type=key?'triangle':'sine';osc.frequency.setValueAtTime(key?740:420,start);osc.frequency.exponentialRampToValueAtTime(key?500:620,start+duration);
    gain.gain.setValueAtTime(.0001,start);gain.gain.exponentialRampToValueAtTime(key ? 0.012 : 0.022,start+.004);gain.gain.exponentialRampToValueAtTime(.0001,start+duration);
    osc.connect(gain);gain.connect(context.destination);osc.onended=()=>{osc.disconnect();gain.disconnect();};osc.start(start);osc.stop(start+duration+.005);
   }catch{}};
   if(context.state==='suspended')Promise.resolve(context.resume()).then(play).catch(()=>{});else play();
  }catch{}
 }
 function feedback(kind){if(disposed||!activated||doc.hidden)return;const now=view.performance.now();if(now-last<(kind==='key'?28:85))return;last=now;pulse(kind);tone(kind);}
 function unlock(e){if(!e.isTrusted)return;activated=true;try{const Audio=view.AudioContext||view.webkitAudioContext;if(Audio){context??=new Audio();if(context.state==='suspended')context.resume()?.catch(()=>{});}}catch{}}
 function click(e){if(!e.isTrusted)return;activated=true;const target=e.target.closest?.('button,a,[role="tab"],summary');if(!target||target.disabled||target.getAttribute('aria-disabled')==='true')return;feedback(target.matches('.bankr-key')?'key':'menu');}
 function input(e){if(e.isTrusted&&e.target.matches?.('input:not([type=checkbox]):not([type=radio]),textarea,[contenteditable=true]')){activated=true;feedback('key');}}
 function change(e){if(e.isTrusted&&e.target.matches?.('select,input[type=checkbox],input[type=radio]')){activated=true;feedback('menu');}}
 const observer=new view.MutationObserver(rows=>{if(rows.some(r=>r.target.matches?.('dialog')))feedback('menu');});observer.observe(doc.body,{subtree:true,attributes:true,attributeFilter:['open']});
 doc.addEventListener('pointerdown',unlock,true);doc.addEventListener('touchend',unlock,true);doc.addEventListener('keydown',unlock,true);doc.addEventListener('click',click,true);doc.addEventListener('input',input,true);doc.addEventListener('change',change,true);
 const suspend=()=>{try{context?.suspend()?.catch(()=>{});}catch{}};const visibility=()=>{if(doc.hidden)suspend();};doc.addEventListener('visibilitychange',visibility);view.addEventListener('pagehide',suspend);
 return {destroy(){disposed=true;observer.disconnect();doc.removeEventListener('pointerdown',unlock,true);doc.removeEventListener('touchend',unlock,true);doc.removeEventListener('keydown',unlock,true);doc.removeEventListener('click',click,true);doc.removeEventListener('input',input,true);doc.removeEventListener('change',change,true);doc.removeEventListener('visibilitychange',visibility);view.removeEventListener('pagehide',suspend);try{context?.close()?.catch(()=>{});}catch{}delete doc.documentElement.dataset.uiFeedback;}};
}
if(typeof document!=='undefined')mountUIFeedback();
