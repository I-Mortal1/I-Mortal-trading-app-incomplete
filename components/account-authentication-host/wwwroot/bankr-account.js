import {nativeTradingRequest,hasNativeTradingTransport} from './native-trading-bridge.mjs?v=key-isolation-20261015';
import {previewMode} from './wallet-api.mjs';
const $=id=>document.getElementById(id),dialog=$('bankr-account-dialog');
let intent='connect',flowId=null,busy=false,generation=0,connected=false,mfa=false;
const native=()=>!previewMode&&hasNativeTradingTransport(window);
const message=value=>$('bankr-account-status').textContent=value;
function controls(){$('bankr-account-credits').hidden=!connected;$('bankr-account-submit').disabled=busy||!native();$('bankr-account-email').disabled=busy||!!flowId;$('bankr-account-code').disabled=busy;$('bankr-account-consent').disabled=busy||!!flowId;$('bankr-connect-account').disabled=connected;$('bankr-create-account').disabled=connected;}
function reset(){flowId=null;mfa=false;$('bankr-account-code-row').hidden=true;$('bankr-account-code').value='';$('bankr-account-code').required=false;$('bankr-account-email').required=true;$('bankr-account-consent').checked=false;$('bankr-account-approval').hidden=true;$('bankr-account-copy-approval').hidden=true;$('bankr-account-approval').removeAttribute('href');$('bankr-account-submit').textContent='Send email code';}
function open(mode){intent=mode;generation++;busy=false;reset();$('bankr-account-title').textContent=mode==='create'?'Create Bankr account':'Connect Bankr account';message(native()?'Verify your email to link Bankr for AI messaging. LLM credits are separate.':'Open the authenticated native I-Mortal app to link an account. This preview cannot create accounts or send email codes.');dialog.showModal();controls();}
$('bankr-connect-account').addEventListener('click',()=>open('connect'));
$('bankr-create-account').addEventListener('click',()=>open('create'));
$('bankr-account-close').addEventListener('click',()=>dialog.close());
function render(result){
 if(result.flowId)flowId=result.flowId;
 if(result.status==='email-code-required'){$('bankr-account-code-row').hidden=false;$('bankr-account-code').required=true;$('bankr-account-submit').textContent='Verify & connect';message('Enter the six-digit code from Bankr’s email. It is used only for account authentication.');$('bankr-account-code').focus();}
 else if(result.status==='mfa-required'){
  let url;try{url=new URL(result.approvalUrl);}catch{throw Error('Bankr approval link could not be verified.');}
  if(url.origin!=='https://bankr.bot'||!/^\/mfa\/confirm\/[A-Za-z0-9_-]{16,512}$/.test(url.pathname)||url.search||url.hash)throw Error('Bankr approval link could not be verified.');
  mfa=true;$('bankr-account-code-row').hidden=true;$('bankr-account-code').required=false;$('bankr-account-approval').href=url.href;$('bankr-account-approval').hidden=false;$('bankr-account-copy-approval').hidden=false;$('bankr-account-submit').textContent='Check approval';message('Bankr requires additional authentication. Open the approval link in your browser, approve it, then check approval.');
 }else{
  connected=result.connected===true;$('bankr-account-credits').hidden=!connected;message(result.message??(connected?'Bankr connected. Messaging also requires LLM credits and the configured native model.':'Bankr status: '+result.status));
  if(connected){flowId=null;$('bankr-account-code-row').hidden=true;$('bankr-account-code').required=false;$('bankr-account-email').required=false;$('bankr-account-submit').textContent='Connected';$('bankr-account-submit').hidden=true;window.dispatchEvent(new CustomEvent('imortal-bankr-account-connected',{detail:{connected:true,canTrade:false}}));}
 }
 controls();
}
$('bankr-account-form').addEventListener('submit',async event=>{
 event.preventDefault();if(busy||!native())return;const epoch=++generation;busy=true;controls();message('Contacting Bankr securely…');
 try{
  let result;
  if(!flowId){if(!$('bankr-account-consent').checked)throw Error('Accept the account-linking notice and Bankr terms first.');result=await nativeTradingRequest('bankr-account-begin',{intent,email:$('bankr-account-email').value.trim(),consent:true});}
  else if(mfa)result=await nativeTradingRequest('bankr-account-resume',{flowId});
  else {const code=$('bankr-account-code').value;$('bankr-account-code').value='';result=await nativeTradingRequest('bankr-account-verify',{flowId,code});}
  if(epoch===generation)render(result);
 }catch(error){if(epoch===generation)message(error.message);}finally{if(epoch===generation){busy=false;controls();}}
});
dialog.addEventListener('close',()=>{generation++;if(flowId&&native())void nativeTradingRequest('bankr-account-cancel',{flowId}).catch(()=>{});busy=false;reset();$('bankr-account-email').value='';$('bankr-account-submit').hidden=false;controls();});
// Discard local authority before closing: never cancel an old flow through a new session.
function resetAccountContext(){generation++;connected=false;busy=false;reset();$('bankr-account-email').value='';$('bankr-account-submit').hidden=false;message('');if(dialog.open)dialog.close();controls();}
for(const event of ['imortal-account-loaded','imortal-account-access-lost','pagehide'])window.addEventListener(event,resetAccountContext);
controls();

$('bankr-account-copy-approval').addEventListener('click',async()=>{try{const link=$('bankr-account-approval');if(link.hidden||!link.href)return;await navigator.clipboard.writeText(link.href);message('Approval link copied. Open it in your browser, then return here to check approval.');}catch{message('Unable to copy the approval link. Use the approval link above in your browser.');}});

$('bankr-account-credits').addEventListener('click',()=>{dialog.close();window.dispatchEvent(new Event('imortal-bankr-credits-open'));});
