import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';
import {inferenceMarketOperation} from './inference.js?v=local-onboarding-20261017';
const $=id=>document.getElementById(id);
let providers=[],account={holdings:[],listings:[]},currentProvider=null,busy=false;
const draftRequests=new Map();
function el(tag,text,cls){const node=document.createElement(tag);if(text)node.textContent=text;if(cls)node.className=cls;return node;}
function button(text,callback){const node=el('button',text);node.type='button';node.addEventListener('click',callback);return node;}
let providerGeneration=0,providerBusy=false,providerCapabilities=null;
const nativeAccounts=()=>new URLSearchParams(location.search).get('preview')!=='1'&&hasNativeTradingTransport(window);
function providerControls(){
 for(const id of ['inference-provider-existing','inference-provider-create','inference-provider-disconnect'])$(id).disabled=providerBusy;
 if(nativeAccounts()){
  $('inference-provider-existing').disabled=providerBusy||providerCapabilities?.existingAccountAvailable!==true;
  $('inference-provider-create').disabled=providerBusy||providerCapabilities?.embeddedEnrollmentAvailable!==true;
 }
 $('inference-provider-consent').disabled=providerBusy;
}
function renderProviderConnection(result,provider){
 const fields=['providerId','status','connected','accountKind','existingAccountAvailable','embeddedEnrollmentAvailable','canPublish','canEarn','canTrade','remoteCredentialRevoked'];
 if(!result||result.providerId!==provider.id||Object.keys(result).some(key=>!fields.includes(key))||typeof result.connected!=='boolean'||result.canPublish!==false||result.canTrade!==false||result.canEarn!==false)throw new Error('Provider account status could not be verified.');
 const connected=result.connected===true;providerCapabilities=result;providerControls();
 $('inference-provider-activation').textContent=connected?'Account access verified. Inference serving, seller activation and confirmed payouts still require separate setup.':'Account verification pending. Serving, selling and payouts remain inactive.';
 $('inference-provider-disconnect').hidden=!connected&&!['verification-required','reauthorization-required'].includes(result.status);
 $('inference-provider-result').textContent=connected
 ? result.accountKind==='seller'?`${provider.name}: seller account linked. Live model serving and publication are not active.`:`${provider.name}: inference API linked for model access. Earning through provider enrollment is separate; no paid queries are active.`
 : result.status==='tee-setup-required'?`${provider.name}: protected TEE onboarding is not configured. Account activation is disabled.`
 : result.status==='coming-soon'?`${provider.name}: coming soon. Enrollment and funding are unavailable.`
 : result.status==='reauthorization-required'?`${provider.name}: authorization expired. Remove the local connection and authorize again.`
 : result.status==='uncertain'||result.status==='reserved'||result.status==='verification-required'
 ? `${provider.name}: account verification or reconciliation is required. No new credential will be created automatically.`
 : result.remoteCredentialRevoked===false
 ? `${provider.name}: local connection removed. The remote provider credential has not been revoked.`
 : `${provider.name}: not connected. ${result.embeddedEnrollmentAvailable?(provider.id==='nosana'?'Connect through the provider authorization screen; no funds will move.':'Native wallet enrollment is available.'):result.existingAccountAvailable?'Use an existing API credential through the native secure screen.':'Protected signer, provider-specific enrollment or native credential setup is required.'}`;
 const card=$('inference-market-providers').querySelector(`[data-inference-provider="${provider.id}"]`);
 if(card)card.querySelector('.inference-provider-badge').textContent=connected?(result.accountKind==='seller'?'Seller account linked':'Inference API linked'):'Not connected';
}
async function showProvider(provider){
 currentProvider=provider;providerCapabilities=null;const generation=++providerGeneration;
 $('inference-provider-create').textContent=provider.id==='nosana'?'Authorize with Nosana':'Create account';
 $('inference-provider-title').textContent=provider.name;
 $('inference-provider-kind').textContent=provider.kind;
 $('inference-provider-account').textContent='Account access: '+provider.account;
 $('inference-provider-tool').textContent='Integration: '+provider.tool;
 $('inference-provider-requirements').textContent=provider.requirements;
 $('inference-provider-route').textContent=provider.connectionPlan.method;
 $('inference-provider-flow').textContent=provider.connectionPlan.inApp;
 $('inference-provider-prerequisites').textContent='Required before activation: attested TEE gateway and protected provider handler. '+provider.connectionPlan.required;
 $('inference-provider-result').textContent=provider.status+' · Not connected';
 $('inference-provider-activation').textContent='Account verification and marketplace activation are separate. No service, sale or payout is active.';
 $('inference-provider-consent').checked=false;$('inference-provider-disconnect').hidden=true;providerControls();
 $('inference-provider-dialog').showModal();
 if(nativeAccounts())try{
  const result=await nativeTradingRequest('inference-account-status',{providerId:provider.id});
  if(generation===providerGeneration&&$('inference-provider-dialog').open)renderProviderConnection(result,provider);
 }catch(error){if(generation===providerGeneration&&$('inference-provider-dialog').open)$('inference-provider-result').textContent=error.message;}
}
for(const node of document.querySelectorAll('[data-inference-market-close]'))node.addEventListener('click',()=>node.closest('dialog').close());
$('inference-provider-dialog').addEventListener('close',()=>{providerGeneration++;});
for(const [id,method] of [['inference-provider-existing','inference-account-connect'],['inference-provider-create','inference-account-create'],['inference-provider-disconnect','inference-account-disconnect']])$(id).addEventListener('click',async()=>{
 if(!currentProvider||providerBusy)return;
 const provider=currentProvider,generation=providerGeneration;
 if(!nativeAccounts()){$('inference-provider-result').textContent='Open the verified native I-Mortal app to connect provider accounts. No account has been connected or created in this browser preview.';return;}
 if(!$('inference-provider-consent').checked){$('inference-provider-result').textContent='Confirm provider account consent before continuing.';return;}
 providerBusy=true;providerControls();$('inference-provider-result').textContent='Continue in the native secure approval screen. No funds will be moved.';
 try{
  const result=await nativeTradingRequest(method,{providerId:provider.id,consent:true});
  if(generation===providerGeneration&&$('inference-provider-dialog').open)renderProviderConnection(result,provider);
 }catch(error){if(generation===providerGeneration&&$('inference-provider-dialog').open)$('inference-provider-result').textContent=error.message;}
 finally{providerBusy=false;providerControls();}
});
function policyForm(){
 const policy=account.marketPreferences;
 for(const input of $('inference-policy-providers').querySelectorAll('input'))input.checked=!input.disabled&&Boolean(policy?.providers?.includes(input.value));
 $('inference-auto-collect').checked=Boolean(policy?.autoCollect);
 $('inference-auto-drafts').checked=Boolean(policy?.autoPrepareDrafts);
 $('inference-policy-rights').checked=Boolean(policy?.rightsConfirmed);
 $('inference-policy-price').value=Number(policy?.unitPriceUsd??1).toFixed(2);
 $('inference-policy-result').textContent='';
 $('inference-policy-dialog').showModal();
}
$('inference-policy-open').addEventListener('click',policyForm);
$('inference-policy-form').addEventListener('submit',async event=>{
 event.preventDefault();if(busy)return;
 const selected=[...$('inference-policy-providers').querySelectorAll('input:checked')].map(x=>x.value);
 const price=Number($('inference-policy-price').value),rights=$('inference-policy-rights').checked;
 const collect=$('inference-auto-collect').checked,drafts=$('inference-auto-drafts').checked;
 if(!Number.isFinite(price)||price<=0||price>1000000||Math.abs(price*100-Math.round(price*100))>0.000001){$('inference-policy-result').textContent='Enter a valid price with at most two decimal places.';return;}
 if((collect||drafts)&&!rights){$('inference-policy-result').textContent='Confirm your collection and licensing authorization.';return;}
 if(drafts&&!selected.length){$('inference-policy-result').textContent='Select a preferred destination.';return;}
 busy=true;const submit=event.currentTarget.querySelector('[type=submit]');submit.disabled=true;
 try{
  await inferenceMarketOperation('markets/configure',{requestId:crypto.randomUUID(),providers:selected,autoCollect:collect,autoPrepareDrafts:drafts,unitPriceUsd:price.toFixed(2),rightsConfirmed:rights});
  $('inference-policy-result').textContent='Preferences saved. Automatic internal drafts apply to new registrations when enabled. Agent collection and external publication are not active.';
 }catch(error){$('inference-policy-result').textContent=error.message;}
 finally{busy=false;submit.disabled=false;}
});
function review(){
 const items=account.holdings.filter(x=>x.availableLicenses>0);
 $('inference-review-items').replaceChildren(...items.map(holding=>{
  const label=el('label',null,'inference-review-row'),input=el('input');input.type='checkbox';input.value=holding.id;
  label.append(input,el('span',`${holding.title} · ${holding.availableLicenses} licenses available`));return label;
 }));
 $('inference-review-prepare').disabled=!items.length;
 $('inference-review-result').textContent=items.length?'': 'No eligible registered analytics yet. Register an owned output from your agent in Inference.';
 $('inference-review-dialog').showModal();
}
$('inference-review-collection').addEventListener('click',review);
$('inference-review-prepare').addEventListener('click',async()=>{
 if(busy)return;
 const selected=[...$('inference-review-items').querySelectorAll('input:checked')].map(x=>x.value);
 if(!selected.length){$('inference-review-result').textContent='Select at least one holding.';return;}
 const policy=account.marketPreferences;
 if(!policy?.rightsConfirmed||!policy.providers?.length){$('inference-review-result').textContent='Save collection settings, preferred destinations and your licensing authorization first.';return;}
 busy=true;$('inference-review-prepare').disabled=true;
 let completed=0;
 try{
  for(const id of selected){
   const holding=account.holdings.find(x=>x.id===id);if(!holding||holding.availableLicenses<1)continue;
   if(!draftRequests.has(id))draftRequests.set(id,{requestId:crypto.randomUUID(),holdingId:id,licenses:holding.availableLicenses,unitPriceUsd:Number(policy.unitPriceUsd).toFixed(2),providers:[...policy.providers]});
   await inferenceMarketOperation('listings/create',draftRequests.get(id));completed++;
   $('inference-review-items').querySelectorAll('input').forEach(input=>{if(input.value===id){input.checked=false;input.disabled=true;}});
  }
  $('inference-review-result').textContent=`${completed} internal drafts prepared. No external publication or sale occurred.`;
 }catch(error){$('inference-review-result').textContent=`${completed} drafts prepared. ${error.message}`;}
 finally{busy=false;$('inference-review-prepare').disabled=false;}
});
window.addEventListener('imortal-inference-summary',event=>{
 account=event.detail;renderServices();
 const eligible=account.holdings.filter(x=>x.availableLicenses>0).length;
 $('inference-crawler-state').textContent=eligible?`${eligible} holdings available for draft review.`:'Waiting for registered analytics.';
 $('inference-crawler-state').closest('.inference-crawler-panel').classList.toggle('has-inference',eligible>0);
 $('inference-market-status').textContent=account.marketPreferences?.providers?.length
 ? `${account.marketPreferences.providers.length} preferred destinations · Protected agent connection pending · No external sales active`
 : 'No providers connected. Choose a provider to inspect account and publishing requirements.';
});
window.addEventListener('imortal-inference-error',()=>{
 account={holdings:[],listings:[]};$('inference-crawler-state').textContent='Account inventory unavailable.';
 $('inference-crawler-state').closest('.inference-crawler-panel').classList.remove('has-inference');
 if($('inference-review-dialog').open)$('inference-review-dialog').close();
});
async function init(){
 try{
  const response=await fetch('/inference-providers.json',{cache:'no-store',credentials:'same-origin',redirect:'error',signal:AbortSignal.timeout(10000)});
  if(!response.ok)throw Error('Provider catalog unavailable.');
  const catalog=await response.json();
  if(catalog.version!==1||!Array.isArray(catalog.providers)||catalog.providers.length!==6||catalog.providers.some(p=>!p.opportunity||!Array.isArray(p.opportunity.needs)||!p.connectionPlan||['method','inApp','required'].some(k=>typeof p.connectionPlan[k]!=='string')))throw Error('Provider catalog unavailable.');
  providers=catalog.providers;renderOpportunities();
  $('inference-market-providers').replaceChildren(...providers.map(provider=>{
   const card=el('article',null,'inference-market-card');card.dataset.inferenceProvider=provider.id;
   const soon=provider.availability==='coming-soon',action=button(soon?'Coming soon':'Account & integration',()=>showProvider(provider));action.disabled=soon;
   card.append(el('h4',provider.name),el('p',provider.kind),el('span',soon?'Coming soon':'Not connected','inference-provider-badge'),action);return card;
  }));
  $('inference-policy-providers').replaceChildren(...providers.map(provider=>{
   const label=el('label',null,'inference-check'),input=el('input');input.type='checkbox';input.value=provider.id;input.disabled=provider.availability==='coming-soon';label.append(input,el('span',provider.name+(input.disabled?' · Coming soon':'')));return label;
  }));
 }catch(error){$('inference-market-status').textContent=error.message;$('inference-policy-open').disabled=true;}
}
void init();

function productTab(product){
 for(const key of ['analytics','services','opportunities']){
  $('inference-'+key+'-panel').hidden=key!==product;
  const tab=$('inference-'+key+'-tab');tab.setAttribute('aria-selected',String(key===product));tab.tabIndex=key===product?0:-1;
 }
}
for(const node of document.querySelectorAll('[data-inference-product]')){
 node.addEventListener('click',()=>productTab(node.dataset.inferenceProduct));
 node.addEventListener('keydown',event=>{
  const tabs=[...document.querySelectorAll('[data-inference-product]')],index=tabs.indexOf(node);
  const next=event.key==='ArrowRight'?(index+1)%tabs.length:event.key==='ArrowLeft'?(index+tabs.length-1)%tabs.length:event.key==='Home'?0:event.key==='End'?tabs.length-1:null;
  if(next!==null){event.preventDefault();tabs[next].click();tabs[next].focus();}
 });
}
function serviceRoute(){
 const provider=providers.find(x=>x.id===$('inference-service-provider').value);
 $('inference-service-route').textContent=provider?.opportunity?provider.opportunity.offer+' · '+provider.opportunity.administration:'Provider catalog unavailable.';
}
function openService(providerId){
 if(!providers.length||providers.find(p=>p.id===providerId)?.availability==='coming-soon')return;
 $('inference-service-form').reset();$('inference-service-provider').value=providers.find(p=>p.availability!=='coming-soon')?.id??'';if(providerId)$('inference-service-provider').value=providerId;
 $('inference-service-result').textContent='';serviceRequest=null;serviceRoute();$('inference-service-dialog').showModal();
}
let serviceRequest=null;
$('inference-service-open').addEventListener('click',()=>openService());
$('inference-service-provider').addEventListener('change',serviceRoute);
$('inference-service-form').addEventListener('input',()=>{serviceRequest=null;});
$('inference-service-form').addEventListener('submit',async event=>{
 event.preventDefault();if(busy)return;
 const providerId=$('inference-service-provider').value,title=$('inference-service-name').value.trim(),modelReference=$('inference-service-model').value.trim(),cost=Number($('inference-service-cap').value),rightsConfirmed=$('inference-service-rights').checked;
 if(!providers.some(x=>x.id===providerId&&x.availability!=='coming-soon')||!title||title.length>120||!/^[-A-Za-z0-9_.:]{1,120}$/.test(modelReference)||!rightsConfirmed||!Number.isFinite(cost)||cost<=0||cost>10000||Math.abs(cost*100-Math.round(cost*100))>0.000001){$('inference-service-result').textContent='Check the platform, reference, daily cost limit and rights confirmation.';return;}
 serviceRequest??={requestId:crypto.randomUUID(),providerId,title,modelReference,dailyCostLimitUsd:cost.toFixed(2),rightsConfirmed};
 busy=true;const submit=event.currentTarget.querySelector('[type=submit]');submit.disabled=true;
 try{await inferenceMarketOperation('services/create',serviceRequest);$('inference-service-result').textContent='Private service draft saved. Deployment, account connection and marketplace publication remain pending.';}
 catch(error){$('inference-service-result').textContent=error.message;}
 finally{busy=false;submit.disabled=false;}
});
function renderServices(){
 const drafts=account.serviceDrafts??[];
 $('inference-service-list').replaceChildren(...(drafts.length?drafts.map(draft=>{
  const row=el('article',null,'inference-item'),name=providers.find(x=>x.id===draft.providerId)?.name??draft.providerId;
  row.append(el('h4',draft.title),el('p',`${name} · ${draft.kind} · ${draft.status}`),el('p',`${draft.modelReference} · planned operating cap $${Number(draft.dailyCostLimitUsd).toFixed(2)}/day`));
  if(draft.status==='draft')row.append(button('Cancel draft',async()=>{
   if(busy)return;busy=true;
   try{await inferenceMarketOperation('services/cancel',{requestId:crypto.randomUUID(),serviceId:draft.id});}
   catch(error){$('inference-market-status').textContent=error.message;}
   finally{busy=false;}
  }));return row;
 }):[el('p','No service plans yet. Prepare a model-serving, subnet or compute-provider opportunity.','empty-state')]));
}
function renderOpportunities(){
 $('inference-service-provider').replaceChildren(...providers.map(provider=>{const option=el('option',provider.name);option.value=provider.id;option.disabled=provider.availability==='coming-soon';if(option.disabled)option.textContent+=' · Coming soon';return option;}));
 $('inference-opportunity-list').replaceChildren(...providers.map(provider=>{
  const card=el('article',null,'inference-market-card'),opportunity=provider.opportunity;
  card.append(el('h4',provider.name),el('p',opportunity.offer),el('p',opportunity.revenue),el('p',opportunity.administration,'muted'));
  const list=el('ol');for(const step of opportunity.needs)list.append(el('li',step));card.append(list);
  const action=button(provider.availability==='coming-soon'?'Coming soon':'Prepare opportunity',()=>openService(provider.id));action.disabled=provider.availability==='coming-soon';card.append(el('p',provider.analyticsLicensing,'muted'),action);return card;
 }));renderServices();
}
