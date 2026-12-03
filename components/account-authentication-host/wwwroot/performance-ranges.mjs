// Only reveal clipped buttons. Centering every tap fights manual scroll gestures.
export function revealRange(bar,button){
 const viewport=bar.getBoundingClientRect(),item=button.getBoundingClientRect(),padding=4;
 let left=bar.scrollLeft;
 if(item.left<viewport.left+padding)left-=viewport.left+padding-item.left;
 else if(item.right>viewport.right-padding)left+=item.right-viewport.right+padding;
 else return false;
 const maximum=Math.max(0,bar.scrollWidth-bar.clientWidth);left=Math.max(0,Math.min(maximum,left));
 if(Math.abs(left-bar.scrollLeft)<1)return false;
 bar.scrollTo?.({left,behavior:window.matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'});return true;
}
export function enableRangeDrag(bar){
 let drag=null,suppressClick=false;
 const stopAnimation=()=>bar.scrollTo?.({left:bar.scrollLeft,behavior:'instant'});
 const down=event=>{if(event.pointerType!=='mouse'||event.button!==0)return;suppressClick=false;stopAnimation();drag={id:event.pointerId,x:event.clientX,y:event.clientY,left:bar.scrollLeft,active:false};};
 const move=event=>{if(!drag||event.pointerId!==drag.id)return;const dx=event.clientX-drag.x,dy=event.clientY-drag.y;if(!drag.active){if(Math.abs(dx)<6)return;if(Math.abs(dy)>Math.abs(dx)){drag=null;return;}if(bar.scrollWidth<=bar.clientWidth){drag=null;return;}drag.active=true;bar.setPointerCapture?.(event.pointerId);bar.classList.add('is-dragging');}event.preventDefault();bar.scrollLeft=Math.max(0,Math.min(bar.scrollWidth-bar.clientWidth,drag.left-dx));};
 const end=event=>{if(!drag||event.pointerId!==drag.id)return;suppressClick=drag.active&&event.type==='pointerup';drag=null;if(bar.hasPointerCapture?.(event.pointerId))bar.releasePointerCapture(event.pointerId);bar.classList.remove('is-dragging');};
 const click=event=>{if(suppressClick&&event.detail!==0){event.preventDefault();event.stopImmediatePropagation();suppressClick=false;}};
 const touch=()=>stopAnimation();
 bar.addEventListener('pointerdown',down);bar.addEventListener('pointermove',move);window.addEventListener('pointerup',end);window.addEventListener('pointercancel',end);bar.addEventListener('lostpointercapture',end);bar.addEventListener('click',click,true);bar.addEventListener('touchstart',touch,{passive:true});
 return()=>{bar.removeEventListener('pointerdown',down);bar.removeEventListener('pointermove',move);window.removeEventListener('pointerup',end);window.removeEventListener('pointercancel',end);bar.removeEventListener('lostpointercapture',end);bar.removeEventListener('click',click,true);bar.removeEventListener('touchstart',touch);drag=null;bar.classList.remove('is-dragging');};
}
