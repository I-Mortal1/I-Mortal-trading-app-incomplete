export function createBankrAccessNotice({dialog,onChange,openClub,clock=Date.now}){
 const doc=dialog.ownerDocument,view=doc.defaultView,$=id=>doc.getElementById(id);let access=null,timer;
 const blocked=()=>!!access&&(!access.resetAt||access.resetAt>clock());
 function render(){
  const box=$('bankr-access-notice');if(!box)return;
  if(access?.resetAt<=clock()){access=null;$('bankr-access-ready').textContent='Bankr’s reported wait has ended. You can try your message again.';}
  box.hidden=!access;if(!access)view.clearInterval(timer);
  if(access){
   const titles={messages:'Message allowance exhausted',rate:'Bankr is temporarily rate limiting messages',credits:'LLM credits required',budget:'Daily LLM spending budget reached',membership:'Bankr membership or eligible access required'};
   $('bankr-access-title').textContent=titles[access.reason];
   const details={messages:access.limit===5?'Your 5-message allowance has been used. Open BNKR Club, or wait for Bankr’s reset.':'Your Bankr message allowance has been used. Review BNKR Club access, or wait for the provider’s reset.',rate:'Wait before sending another message. This is a temporary rate limit, not your daily message allowance.',credits:'Add LLM Gateway credits to continue. BNKR Club membership does not include Gateway credits; waiting 24 hours does not replenish purchased credits.',budget:'Your rolling 24-hour LLM spending budget has been reached. Capacity returns as earlier usage ages out. Check your budget and credit status on Bankr.',membership:'Review BNKR Club or eligible LLM credit access. A new subscription requires your explicit approval.'};
   $('bankr-access-description').textContent=details[access.reason];
   $('bankr-access-club').hidden=!['messages','membership'].includes(access.reason);
   $('bankr-access-credits').hidden=!['credits','budget','membership'].includes(access.reason);
   const reset=$('bankr-access-reset');
   if(access.resetAt){const remaining=Math.max(1,Math.ceil((access.resetAt-clock())/1000)),h=Math.floor(remaining/3600),m=Math.floor(remaining%3600/60),s=remaining%60;reset.textContent='Try again in '+(h?h+'h ':'')+m+'m '+s+'s · '+new Date(access.resetAt).toLocaleString();}
   else reset.textContent=['messages','rate'].includes(access.reason)?'Bankr has not supplied a reset time. Check access again later.':'';
  }
  onChange();
 }
 function show(value){
  if(value?.source!=='bankr'||!['messages','rate','credits','budget','membership'].includes(value.reason))return false;
  access={reason:value.reason,limit:Number.isInteger(value.limit)?value.limit:undefined};const reset=Number(value.resetAt);if(Number.isFinite(reset)&&reset>0&&reset<=clock()+7*86400000)access.resetAt=reset;
  $('bankr-access-ready').textContent='';render();start();return true;
 }
 function start(){view.clearInterval(timer);if(access?.resetAt&&dialog.open)timer=view.setInterval(render,1000);}
 function reset(){access=null;view.clearInterval(timer);$('bankr-access-ready').textContent='';render();}
 $('bankr-access-club')?.addEventListener('click',openClub);
 $('bankr-access-credits')?.addEventListener('click',()=>{dialog.close();view.dispatchEvent(new view.Event('imortal-bankr-credits-open'));});
 $('bankr-access-retry')?.addEventListener('click',()=>{reset();$('bankr-message').focus();});
 dialog.addEventListener('close',()=>view.clearInterval(timer));
 return {show,blocked,reset,refresh(){render();start();}};
}
