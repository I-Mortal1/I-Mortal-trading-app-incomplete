// Informational readiness only. Browser state cannot enable native execution.
const $=id=>document.getElementById(id);
function panel(select){
 const section=document.createElement('section');section.className='network-readiness';section.id=select.id+'-readiness';
 section.setAttribute('role','status');section.setAttribute('aria-live','polite');
 (select.closest('label')||select).after(section);return section;
}
const transaction=$('transaction-network'),swap=$('swap-network');
const transactionPanel=panel(transaction),swapPanel=panel(swap);
let action='send';
function render(select,section,kind){
 const name=select.selectedOptions[0]?.textContent?.trim()||'Selected network';
 const title=document.createElement('strong');title.textContent=`${name} · Live ${kind} unavailable`;
 const text=document.createElement('p');
 text.textContent=kind==='receive'
  ?'Requires a provisioned and verified receiving address for this network. An address from another network is not a substitute.'
  :kind==='buy'||kind==='sell'
   ?'Requires a configured provider route for this asset, network and region. Fiat checkout, fees and delivery must be confirmed by the provider.'
   :'Requires a verified token deployment, funded native wallet, live quote and fee estimate, simulation, device approval and an authorized signing route.';
 section.replaceChildren(title,text);
}
function update(){render(transaction,transactionPanel,action);render(swap,swapPanel,'swap');}
transaction.addEventListener('change',update);swap.addEventListener('change',update);
window.addEventListener('imortal-transaction-open',event=>{action=event.detail?.action||'send';update();});
for(const event of ['imortal-token-picked','imortal-market-token-action'])window.addEventListener(event,()=>queueMicrotask(update));
for(const select of [transaction,swap])new MutationObserver(update).observe(select,{childList:true,subtree:true});
update();
