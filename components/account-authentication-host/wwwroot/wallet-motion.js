// Motion is presentation only: native dialog focus, Escape and close semantics stay intact.
const reduced=window.matchMedia('(prefers-reduced-motion: reduce)');
const mobile=window.matchMedia('(max-width: 650px)');
const carousel=document.querySelector('.action-carousel');
export function nextCarouselPosition(position,direction,maximum,seconds){
 const next=position+direction*18*Math.min(seconds,.05);
 return {position:Math.max(0,Math.min(maximum,next)),direction:next>=maximum?-1:next<=0?1:direction};
}
if(carousel&&window.requestAnimationFrame){
 let last=0,direction=1,resumeAt=0,frame=0,dragging=false;
 const pause=()=>{resumeAt=performance.now()+3500;carousel.classList.remove('is-auto-scrolling');};
 carousel.addEventListener('pointerdown',()=>{dragging=true;pause();});
 window.addEventListener('pointerup',()=>{dragging=false;pause();});
 window.addEventListener('pointercancel',()=>{dragging=false;pause();});
 for(const event of ['wheel','touchstart','touchmove','touchend','keydown','focusin'])carousel.addEventListener(event,pause,{passive:true});
 function tick(now){
  const seconds=last?(now-last)/1000:0;last=now;
  if(mobile.matches&&!reduced.matches&&!document.hidden&&!dragging&&now>=resumeAt&&!document.querySelector('dialog[open]')&&!carousel.contains(document.activeElement)){
   const maximum=carousel.scrollWidth-carousel.clientWidth;
   if(maximum>0){carousel.classList.add('is-auto-scrolling');const next=nextCarouselPosition(carousel.scrollLeft,direction,maximum,seconds);carousel.scrollLeft=next.position;direction=next.direction;}
  }else carousel.classList.remove('is-auto-scrolling');
  frame=window.requestAnimationFrame(tick);
 }
 frame=window.requestAnimationFrame(tick);
 window.addEventListener('pagehide',()=>window.cancelAnimationFrame(frame));
 window.addEventListener('pageshow',event=>{if(event.persisted){last=0;frame=window.requestAnimationFrame(tick);}});
}
function enter(dialog){
 if(reduced.matches||!dialog.animate)return;
 const settings=dialog.id.startsWith('settings-');
 const base=document.querySelector('.holdings-card')?.getBoundingClientRect().bottom??window.innerHeight;
 const distance=Math.max(40,Math.min(window.innerHeight,base-dialog.getBoundingClientRect().top));
 dialog.getAnimations().forEach(animation=>animation.cancel());
 dialog.animate([{opacity:0,transform:settings?'translateX(65px)':`translateY(${distance}px)`},{opacity:1,transform:'translate(0,0)'}],{duration:settings?300:420,easing:'cubic-bezier(.2,.75,.25,1)'});
}
const observer=new window.MutationObserver(records=>{
 for(const record of records)if(record.target.open&&record.oldValue===null)enter(record.target);
});
for(const dialog of document.querySelectorAll('dialog'))observer.observe(dialog,{attributes:true,attributeFilter:['open'],attributeOldValue:true});
window.addEventListener('imortal-settings-panel',()=>{
 const body=document.getElementById('settings-detail-body');
 if(!reduced.matches&&body?.animate){body.getAnimations().forEach(animation=>animation.cancel());body.animate([{opacity:0,transform:'translateX(24px)'},{opacity:1,transform:'translateX(0)'}],{duration:280,easing:'ease-out'});}
});
