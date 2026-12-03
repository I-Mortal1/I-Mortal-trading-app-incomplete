// Presentation-only dismissal. Existing close handlers retain all native cleanup.
const closeSelector='button[data-close],button.dialog-close,button[aria-label^="Close" i],button[id$="-close"]';
const interactive='button,a,input,textarea,select,label,video,canvas,[contenteditable="true"],[role="button"]';
export function mountMobileMenuDismiss(doc=document,{mobileOnly=true}={}){
 const view=doc.defaultView;if(!view||doc.documentElement.dataset.mobileMenuDismiss)return;
 doc.documentElement.dataset.mobileMenuDismiss='true';
 const mobile=()=>!mobileOnly||(view.matchMedia?.('(max-width:700px)').matches??view.innerWidth<=700);
 let stack=[],last=null,down=null,suppressUntil=-1;
 const top=()=>{stack=stack.filter(d=>d.isConnected&&d.open);return stack.at(-1);};
 function observe(){for(const d of doc.querySelectorAll('dialog[open]'))if(!stack.includes(d))stack.push(d);top();}
 const observer=new view.MutationObserver(observe);observer.observe(doc.body,{subtree:true,attributes:true,attributeFilter:['open'],childList:true});observe();
 function dismiss(d){
  last=null;down=null;
  if(!mobile()||!d?.open||d!==top())return;
  // Only invoke a CLOSE control, never a confirmation, approval or back action.
  const button=[...d.querySelectorAll(closeSelector)].find(b=>!b.disabled&&b.closest('dialog')===d);
  if(button)button.click();else d.close();
  suppressUntil=view.performance.now()+500;
 }
 const outside=(d,e)=>{const r=d.getBoundingClientRect();return e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom;};
 function start(e){if(e.target.closest?.('.mobile-persistent-nav')){down=null;last=null;return;}if(!mobile()||e.isPrimary===false||e.button>0)return;const d=top();down=d?{dialog:d,x:e.clientX,y:e.clientY,outside:outside(d,e)}:null;}
 function end(e){
  if(!mobile()||e.isPrimary===false||e.button>0)return;
  const d=top(),p=down;down=null;
  if(!d||!p||p.dialog!==d||Math.hypot(e.clientX-p.x,e.clientY-p.y)>12){last=null;return;}
  if(p.outside&&outside(d,e)){dismiss(d);return;}
  if(e.target.closest?.(interactive)){last=null;return;}
  const now=view.performance.now();
  if(last?.dialog===d&&now-last.time<=350&&Math.hypot(e.clientX-last.x,e.clientY-last.y)<=28){dismiss(d);return;}
  last={dialog:d,time:now,x:e.clientX,y:e.clientY};
 }
 function dbl(e){if(e.target.closest?.('.mobile-persistent-nav'))return;if(mobile()&&view.performance.now()>suppressUntil&&!e.target.closest?.(interactive))dismiss(top());}
 function click(e){if(e.target.closest?.('.mobile-persistent-nav'))return;if(mobile()&&e.isTrusted&&view.performance.now()<=suppressUntil){e.preventDefault();e.stopImmediatePropagation();}}
 const cancel=()=>{down=null;last=null;},close=()=>{last=null;down=null;top();};
 doc.addEventListener('click',click,true);doc.addEventListener('pointerdown',start);doc.addEventListener('pointerup',end);doc.addEventListener('pointercancel',cancel);doc.addEventListener('dblclick',dbl);
 doc.addEventListener('close',close,true);
 return {destroy(){observer.disconnect();doc.removeEventListener('close',close,true);doc.removeEventListener('pointercancel',cancel);doc.removeEventListener('click',click,true);doc.removeEventListener('pointerdown',start);doc.removeEventListener('pointerup',end);doc.removeEventListener('dblclick',dbl);delete doc.documentElement.dataset.mobileMenuDismiss;}};
}
if(typeof document!=='undefined')mountMobileMenuDismiss();
