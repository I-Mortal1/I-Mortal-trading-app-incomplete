// Move the ORIGINAL controls into the active modal's top layer; never clone
// controls or make the rest of a protected modal's document non-inert.
export function mountPersistentNavigation(doc=document){
 const view=doc.defaultView,bar=doc.querySelector('.wallet-header > .header-right'),menu=doc.getElementById('nav-menu');
 if(!view||!bar||bar.dataset.persistentMounted)return;
 bar.dataset.persistentMounted='true';
 const home=doc.createComment('wallet navigation home'),menuHome=doc.createComment('quick navigation home');bar.before(home);menu?.before(menuHome);
 const query=view.matchMedia?.('(max-width:650px), (hover:none) and (pointer:coarse)'),mobile=()=>query?query.matches:view.innerWidth<=650;
 let stack=[],host=null,scheduled=false,destroyed=false;
 function hide(){try{if(bar.matches(':popover-open'))bar.hidePopover();}catch{}bar.removeAttribute('popover');}
 function sync(){
  scheduled=false;if(destroyed)return;stack=stack.filter(d=>d.isConnected&&d.open);
  for(const d of doc.querySelectorAll('dialog[open]'))if(!stack.includes(d))stack.push(d);
  const next=mobile()?stack.at(-1):null;
  if(host!==next){host?.removeAttribute('data-mobile-nav-host');hide();host=next;}
  if(!mobile()){
   hide();bar.classList.remove('mobile-persistent-nav');if(home.nextSibling!==bar)home.after(bar);if(menu&&menuHome.nextSibling!==menu)menuHome.after(menu);return;
  }
  bar.classList.add('mobile-persistent-nav');if(menu&&menu.parentNode!==bar)bar.append(menu);
  const parent=host||home.parentNode;if(bar.parentNode!==parent){hide();if(host)host.append(bar);else home.after(bar);}
  if(host){host.setAttribute('data-mobile-nav-host','');if(typeof bar.showPopover==='function'){bar.setAttribute('popover','manual');try{if(!bar.matches(':popover-open'))bar.showPopover();}catch{bar.removeAttribute('popover');}}}
 }
 function schedule(){if(!destroyed&&!scheduled){scheduled=true;view.queueMicrotask(sync);}}
 const observer=new view.MutationObserver(schedule);observer.observe(doc.body,{childList:true,subtree:true,attributes:true,attributeFilter:['open']});
 function navigation(event){
  if(!mobile()||!bar.contains(event.target))return;
  const target=event.target.closest('button');if(!target||target.disabled)return;
  if(target.closest('#nav-menu')?.matches('#nav-menu')){for(const d of [...doc.querySelectorAll('dialog[open]')].reverse())d.close();return;}
  const destination={'open-settings':'settings-dialog','open-market-search':'search-dialog','connect-exchange':'exchange-dialog','open-payments':'payment-dialog'}[target.id];
  if(destination&&doc.getElementById(destination)?.open)for(const d of [...stack].reverse()){if(!d.open)continue;if(d.id===destination)break;d.close();}
 }
 doc.addEventListener('click',navigation,true);doc.addEventListener('close',schedule,true);query?.addEventListener?.('change',schedule);view.addEventListener('resize',schedule);sync();
 return {destroy(){destroyed=true;observer.disconnect();doc.removeEventListener('click',navigation,true);doc.removeEventListener('close',schedule,true);query?.removeEventListener?.('change',schedule);view.removeEventListener('resize',schedule);host?.removeAttribute('data-mobile-nav-host');hide();bar.classList.remove('mobile-persistent-nav');home.after(bar);if(menu)menuHome.after(menu);home.remove();menuHome.remove();delete bar.dataset.persistentMounted;}};
}
if(typeof document!=='undefined')mountPersistentNavigation();
