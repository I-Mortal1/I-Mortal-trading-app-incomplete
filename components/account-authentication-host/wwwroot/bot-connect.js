const $=id=>document.getElementById(id);
const dialog=$('bot-dialog'), button=$('bot-connect'), consent=$('bot-consent'), link=$('bot-authorize');
const preview=new URLSearchParams(location.search).get('preview')==='1';
let generation=0, busy=false, ready=false, available=false;
const messages={ONECLAW_SILENT_ONBOARDING_REQUIRED:'I-Mortal’s 1Claw app must be configured for silent onboarding before in-app signup can continue.',ONECLAW_FREE_PLAN_REQUIRED:'The provisioning template must explicitly select the Free plan. No paid plan will be selected automatically.',ONECLAW_FREE_PLAN_NOT_CONFIRMED:'Your signer is saved, but 1Claw has not confirmed the Free tier. Retry to check it without creating another signer.',ONECLAW_CONSENT_REQUIRED:'Confirm the account and signer setup above first.',ONECLAW_TEMPLATE_NOT_SIGNING_ONLY:'The server provisioning template must restrict the agent to signing. Contact support.',ONECLAW_RECONCILIATION_REQUIRED:'Setup needs operator recovery. No new agent will be created automatically.',ONECLAW_SETUP_INCOMPLETE:'Setup was interrupted. Retry to recover the same request; trading remains off.',ONECLAW_PROVIDER_UNAVAILABLE:'1Claw could not complete setup. Retry later. Trading remains off.'};
function controls(){button.setAttribute('aria-busy',String(busy));button.disabled=busy||ready||!available||!consent.checked||preview;consent.disabled=busy||ready||preview;}
function clearLink(){$('bot-copy-link').hidden=true;link.hidden=true;link.removeAttribute('href');}
function authorizationUrl(value){try{const url=new URL(value);return url.protocol==='https:'&&url.hostname==='1claw.co'&&!url.username&&!url.password&&!url.port&&!url.hash&&/^\/connect\/[a-z0-9-]+\/link$/.test(url.pathname)?url.href:null;}catch{return null;}}
async function request(path,payload){
 const csrf=await fetch('/auth/web/csrf',{credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(15000)});
 if(!csrf.ok)throw Error('Session verification unavailable.');const {token}=await csrf.json();
 const response=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(90000),headers:{'Content-Type':'application/json','X-CSRF-Token':token},body:JSON.stringify(payload)});
 if(response.status===401)throw Error('Sign in to I-Mortal before connecting your agent.');
 const result=await response.json();
 if(!response.ok)throw Error(result.status==='unavailable'?result.message:messages[result.code]??'Agent setup could not be verified. No trading connection was confirmed.');return result;
}
function render(result){
 clearLink();available=result.available===true;ready=result.status==='ready'&&result.connected===true;
 if(result.canTrade!==false)throw Error('Unexpected trading authorization response.');
 $('bot-status').textContent=result.message;$('bot-open-exchanges').hidden=!ready;$('exchange-bot-message').textContent=ready?'1claw account connection recorded. Trading remains disabled until protected signing and exchange permissions are verified.':'Connect your bot to 1Claw, then review the selected exchange’s trading permissions.';
 button.firstChild.textContent=ready?'1Claw connected ':'Request account connection ';
 $('bot-signer').hidden=!ready;$('bot-signer').textContent=ready&&/^0x[0-9a-fA-F]{40}$/.test(result.signerAddress??'')?'Agent signer: '+result.signerAddress:'';
 if(result.status==='link-required'){const url=authorizationUrl(result.authorizationUrl);if(!url)throw Error('The account linking destination could not be verified.');link.href=url;link.hidden=false;$('bot-copy-link').hidden=false;}
 controls();
 // Public metadata only. This event never contains API credentials or an owner key.
 if(ready)window.dispatchEvent(new CustomEvent('imortal-bot-connected',{detail:{provider:'1claw',agentId:result.agentId,signerAddress:result.signerAddress,canTrade:false}}));
}
async function load(){const current=++generation;clearLink();$('bot-signer').hidden=true;$('bot-open-exchanges').hidden=true;ready=false;available=false;
 if(preview){$('bot-status').textContent='Design preview. Sign in with a verified account to create your 1Claw vault and agent signer.';controls();return;}
 busy=true;controls();$('bot-status').textContent='Checking agent connection…';
 try{const result=await request('/auth/web/agent/status',{});if(current===generation&&dialog.open)render(result);}catch(error){if(current===generation&&dialog.open)$('bot-status').textContent=error.message;}
 finally{if(current===generation){busy=false;controls();}}
}
$('bot-copy-link').addEventListener('click',async()=>{const url=authorizationUrl(link.getAttribute('href'));if(!url)return;try{await navigator.clipboard.writeText(url);$('bot-status').textContent='Approval link copied. Open it in your browser, then return and retry Connect.';}catch{$('bot-status').textContent='Clipboard unavailable. Use the approval link in your browser.';}});
$('exchange-bot-connect').addEventListener('click',()=>{$('exchange-dialog').close();dialog.showModal();});
$('bot-open-exchanges').addEventListener('click',()=>{if(!ready)return;dialog.close();$('connect-exchange').click();});
consent.addEventListener('change',controls);
button.addEventListener('click',async()=>{if(busy||ready||preview||!consent.checked)return;const current=++generation;busy=true;controls();clearLink();$('bot-status').textContent='Requesting your 1claw account connection…';
 try{const result=await request('/auth/web/agent/connect',{consent:true});if(current===generation&&dialog.open)render(result);}catch(error){if(current===generation&&dialog.open)$('bot-status').textContent=error.message;}
 finally{if(current===generation){busy=false;controls();}}
});
new MutationObserver(()=>{if(dialog.open)void load();else{generation++;busy=false;consent.checked=false;clearLink();controls();}}).observe(dialog,{attributes:true,attributeFilter:['open']});
window.addEventListener('imortal-account-loaded',()=>{generation++;ready=false;consent.checked=false;clearLink();controls();if(dialog.open)void load();});
window.addEventListener('pagehide',()=>{generation++;});
controls();
