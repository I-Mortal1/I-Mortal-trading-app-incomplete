const $ = id => document.getElementById(id);
const preview = new URLSearchParams(location.search).get('preview') === '1';
let csrf = null, selectedHolding = null, registrationId = null, listingId = null, busy = false;
let inventory = { holdings: [], listings: [], ledger: [] };
const uuid = () => crypto.randomUUID();
async function api(path, body = {}) {
  if (!csrf) {
    const response = await fetch('/auth/web/csrf', { credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(15000) });
    if (!response.ok) throw new Error('Unable to verify the account session.');
    csrf = (await response.json()).token;
  }
  const response = await fetch('/auth/web/inference/' + path, {method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(15000),
    headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)});
  if (response.status === 401) { location.replace('/#login'); throw new Error('Sign in to access inference holdings.'); }
  if (!response.ok) {
    const error = await response.json().catch(()=>({}));
    const messages = {INFERENCE_STORAGE_UNAVAILABLE:'Encrypted inference storage must be configured before holdings can be saved.',INFERENCE_STATE_CONFLICT:'The request conflicts with existing inventory. Check duplicate analysis or available licenses.',INVALID_INFERENCE_INPUT:'Check the analysis fields, rights confirmation, quantities and price.',INFERENCE_NOT_FOUND:'This holding or listing is not available in your account.',INFERENCE_STORAGE_INTEGRITY_FAILURE:'The stored account could not pass its integrity check.'};
    throw new Error(messages[error.code] ?? 'Inference request failed. Your account was not updated.');
  }
  return response.json();
}
function entry(operation, referenceId, licenses) { inventory.ledger.push({sequence:inventory.ledger.length+1,operation,referenceId,licenses,at:new Date().toISOString()}); }
function summary() {
  const holdings=inventory.holdings.map(holding=>{
    const reserved=inventory.listings.filter(x=>x.holdingId===holding.id&&x.status==='draft').reduce((sum,x)=>sum+x.licenses,0);
    return {...holding, reservedLicenses:reserved,availableLicenses:holding.licenses-reserved};
  });
  return {serviceDrafts:inventory.serviceDrafts??[],marketPreferences:inventory.marketPreferences??null,holdings,listings:inventory.listings,ledger:inventory.ledger,availableLicenses:holdings.reduce((sum,x)=>sum+x.availableLicenses,0),reservedLicenses:holdings.reduce((sum,x)=>sum+x.reservedLicenses,0),settledRevenueUsd:0};
}
function element(tag,text,className) { const item=document.createElement(tag);item.textContent=text;if(className)item.className=className;return item; }
function action(text,handler,disabled=false) { const button=element('button',text);button.type='button';button.disabled=disabled;button.addEventListener('click',handler);return button; }
function render(account) {
  window.dispatchEvent(new CustomEvent('imortal-inference-summary',{detail:account}));
  $('inference-count').textContent=account.holdings.length;
  $('inference-available').textContent=account.availableLicenses;
  $('inference-reserved').textContent=account.reservedLicenses;
  $('inference-revenue').textContent=new Intl.NumberFormat(undefined,{style:'currency',currency:'USD'}).format(account.settledRevenueUsd);
  const rows=account.holdings.map(holding=>{
    const row=element('article','','inference-item');
    row.append(element('h3',holding.title),element('p',`${holding.market} · ${holding.agentReference}`,'muted'),element('p',`${holding.availableLicenses} available · ${holding.reservedLicenses} reserved · ${holding.licenses} total licenses`),element('p',`SHA-256: ${holding.contentSha256}`,'inference-hash'));
    const controls=element('div','','inference-item-actions');
    controls.append(action('View analysis',async()=>{try{const item=preview?inventory.holdings.find(x=>x.id===holding.id):await api('read',{holdingId:holding.id});$('inference-read-title').textContent=item.title;$('inference-read-content').textContent=item.analysis;$('inference-read-dialog').showModal();}catch(error){$('inference-status').textContent=error.message;}}),action('Prepare listing',()=>{selectedHolding=holding;listingId=null;$('inference-list-form').reset();$('inference-selected-name').textContent=holding.title;$('inference-list-quantity').max=holding.availableLicenses;$('inference-list-error').textContent='';$('inference-list-dialog').showModal();},holding.availableLicenses===0));
    row.append(controls);return row;
  });
  $('inference-holdings').replaceChildren(...(rows.length?rows:[element('p','No analysis registered yet. Register an output from your trading agent to start your inventory.','empty-state')]));
  $('inference-listings').replaceChildren(...(account.listings.length?account.listings.map(listing=>{
    const holding=account.holdings.find(x=>x.id===listing.holdingId),row=element('div','','inference-item');
    row.append(element('h3',holding?.title??'Analysis'),element('p',`${listing.licenses} licenses · $${Number(listing.unitPriceUsd).toFixed(2)} each · ${listing.status}`));
    if(listing.status==='draft')row.append(action('Cancel draft',async()=>{if(busy)return;busy=true;try{if(preview){listing.status='cancelled';entry('cancel-listing',listing.id,listing.licenses);}else await api('listings/cancel',{requestId:uuid(),listingId:listing.id});await load();}catch(error){$('inference-status').textContent=error.message;}finally{busy=false;}}));
    return row;
  }):[element('p','No listing drafts. Preparing a draft reserves licenses; it does not publish to a marketplace.','empty-state')]));
  $('inference-ledger').replaceChildren(...(account.ledger.length?account.ledger.slice().reverse().map(item=>element('p',`#${item.sequence} · ${item.operation} · ${item.licenses} licenses · ${new Date(item.at).toLocaleString()}`,'inference-ledger-row')):[element('p','No account entries yet.','empty-state')]));
}
async function load() {
  try {
    const account=preview?summary():await api('account');render(account);
    $('inference-status').textContent=preview?'Temporary preview account. Nothing is saved to a user account, and changes disappear on refresh. No marketplace is connected.':'Encrypted account storage. Source references are user supplied. Draft listings reserve licenses; sales and settlement require a marketplace connection.';
    $('inference-register-open').disabled=false;
  }catch(error){$('inference-status').textContent=error.message;$('inference-register-open').disabled=true;window.dispatchEvent(new CustomEvent('imortal-inference-error',{detail:error.message}));}
}
window.addEventListener('imortal-inference-open',()=>void load());
$('inference-register-open').addEventListener('click',()=>{$('inference-register-error').textContent='';$('inference-register-dialog').showModal();});
for(const button of document.querySelectorAll('[data-inference-close]'))button.addEventListener('click',()=>$(button.dataset.inferenceClose).close());
$('inference-register-form').addEventListener('input',()=>{registrationId=null;});
$('inference-list-form').addEventListener('input',()=>{listingId=null;});
$('inference-register-form').addEventListener('submit',async event=>{
  event.preventDefault();if(busy)return;busy=true;const submit=event.currentTarget.querySelector('[type="submit"]');submit.disabled=true;
  try {
    registrationId??=uuid();
    const request={requestId:registrationId,title:$('inference-name').value.trim(),market:$('inference-market').value.trim(),agentReference:$('inference-agent').value.trim(),analysis:$('inference-analysis').value.trim(),licenses:Number($('inference-license-count').value),rightsConfirmed:$('inference-rights').checked};
    if(!request.title||!request.market||!request.agentReference||!request.analysis||!request.rightsConfirmed||!Number.isSafeInteger(request.licenses)||request.licenses<1||request.licenses>1000000)throw new Error('Complete all fields and confirm your rights to offer the analysis.');
    if(preview){
      const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(request.analysis));const contentSha256=Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('').toUpperCase();
      if(inventory.holdings.some(x=>x.contentSha256===contentSha256))throw new Error('This analysis is already registered in the preview.');
      const holding={...request,id:uuid(),contentSha256,registeredAt:new Date().toISOString()};inventory.holdings.push(holding);entry('register',holding.id,holding.licenses);
      const policy=inventory.marketPreferences;
      if(policy?.autoPrepareDrafts&&policy.rightsConfirmed&&policy.providers?.length){const draft={id:uuid(),holdingId:holding.id,licenses:holding.licenses,unitPriceUsd:policy.unitPriceUsd,providers:[...policy.providers],status:'draft',createdAt:new Date().toISOString()};inventory.listings.push(draft);entry('auto-reserve-listing',draft.id,draft.licenses);}
    }else await api('register',request);
    $('inference-register-dialog').close();$('inference-register-form').reset();registrationId=null;await load();
  }catch(error){$('inference-register-error').textContent=error.message;}finally{busy=false;submit.disabled=false;}
});
$('inference-list-form').addEventListener('submit',async event=>{
  event.preventDefault();if(busy||!selectedHolding)return;busy=true;const submit=event.currentTarget.querySelector('[type="submit"]');submit.disabled=true;
  try{
    listingId??=uuid();const licenses=Number($('inference-list-quantity').value),price=Number($('inference-unit-price').value);
    if(!Number.isSafeInteger(licenses)||licenses<1||licenses>selectedHolding.availableLicenses||!Number.isFinite(price)||price<=0||price>1000000)throw new Error('Check available licenses and the asking price.');
    const request={requestId:listingId,holdingId:selectedHolding.id,licenses,unitPriceUsd:price.toFixed(2)};
    if(preview){const listing={...request,id:uuid(),status:'draft',createdAt:new Date().toISOString()};inventory.listings.push(listing);entry('reserve-listing',listing.id,licenses);}else await api('listings/create',request);
    $('inference-list-dialog').close();listingId=null;await load();
  }catch(error){$('inference-list-error').textContent=error.message;}finally{busy=false;submit.disabled=false;}
});
$('inference-read-dialog').addEventListener('close',()=>{$('inference-read-content').textContent='';});

// Same account/session/CSRF boundary as the holdings UI. Preview state is memory-only.
export async function inferenceMarketOperation(path, request) {
  if (!['markets/configure','listings/create','services/create','services/cancel'].includes(path)) throw new Error('Unsupported inference operation.');
  if (!preview) {
    const result = await api(path, request);
    await load();
    return result;
  }
  if(request.providerId==='bittensor'||request.providers?.includes('bittensor'))throw new Error('Bittensor is coming soon.');
  if (path === 'services/create') {
    inventory.serviceDrafts??=[];
    const prior=inventory.serviceDrafts.find(x=>x.requestId===request.requestId);
    if(prior)return prior;
    if(inventory.serviceDrafts.some(x=>x.providerId===request.providerId&&x.modelReference===request.modelReference&&x.status==='draft'))throw new Error('This provider plan already has an active draft.');
    const kind=['surplus','morpheus'].includes(request.providerId)?'model-serving':request.providerId==='bittensor'?'subnet-miner':'compute-provider';
    const draft={...request,id:uuid(),kind,status:'draft',createdAt:new Date().toISOString()};inventory.serviceDrafts.push(draft);entry('prepare-service',draft.id,0);
  } else if(path === 'services/cancel') {
    const draft=inventory.serviceDrafts?.find(x=>x.id===request.serviceId);if(!draft||draft.status!=='draft')throw new Error('Service draft unavailable.');
    draft.status='cancelled';entry('cancel-service',draft.id,0);
  } else if (path === 'markets/configure') {
    inventory.marketPreferences = {...request, updatedAt:new Date().toISOString()};
  } else {
    const existing = inventory.listings.find(x=>x.requestId===request.requestId);
    if (existing) return existing;
    const holding=summary().holdings.find(x=>x.id===request.holdingId);
    if (!holding || !Number.isSafeInteger(request.licenses) || request.licenses<1 || request.licenses>holding.availableLicenses) throw new Error('Insufficient available licenses.');
    const listing={...request,id:uuid(),status:'draft',createdAt:new Date().toISOString()};
    inventory.listings.push(listing);entry('reserve-listing',listing.id,listing.licenses);
  }
  await load();
  return inventory.marketPreferences;
}
