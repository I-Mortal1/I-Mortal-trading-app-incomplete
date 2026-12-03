const header=document.querySelector('.wallet-header'),heading=document.querySelector('.wallet-account-heading'),owner=document.getElementById('wallet-owner-label'),address=document.querySelector('.wallet-account-address'),menu=document.getElementById('nav-menu'),trigger=document.getElementById('open-nav-menu');
function sizeLogo(){const height=address.getBoundingClientRect().bottom-owner.getBoundingClientRect().top;if(height>0)header.style.setProperty('--account-logo-height',height+'px');}
function positionMenu(){
 if(menu.hidden)return;
 const button=trigger.getBoundingClientRect(),gap=10,width=menu.offsetWidth,height=menu.offsetHeight;
 const left=Math.max(8,Math.min(innerWidth-width-8,button.left+(button.width-width)/2));
 if(menu.parentElement.classList.contains('mobile-persistent-nav')){
  // The mobile menu is positioned inside the bottom bar, not the viewport.
  // Center it over its own trigger while clamping to the screen edges.
  menu.style.setProperty('--nav-popup-left',(left-menu.parentElement.getBoundingClientRect().left)+'px');
  menu.style.removeProperty('left');menu.style.removeProperty('top');return;
 }
 menu.style.removeProperty('--nav-popup-left');
 const above=button.top-height-gap,top=above>=8?above:Math.min(innerHeight-height-8,button.bottom+gap);
 menu.style.left=left+'px';menu.style.top=Math.max(8,top)+'px';
}
if(typeof ResizeObserver==='function'){const observer=new ResizeObserver(()=>{sizeLogo();positionMenu();});observer.observe(heading);observer.observe(header);observer.observe(menu);}
sizeLogo();
new MutationObserver(positionMenu).observe(menu,{attributes:true,attributeFilter:['hidden']});
window.addEventListener('resize',()=>{sizeLogo();positionMenu();});window.addEventListener('scroll',positionMenu,{passive:true});
