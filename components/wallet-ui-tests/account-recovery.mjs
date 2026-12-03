import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=process.argv[2]?pathToFileURL(resolve(process.argv[2])+'/'):new URL('../account-authentication-host/wwwroot/',import.meta.url);
const {mountAccountRecovery}=await import(new URL('account-recovery.js',root));
const {mountDeviceManager}=await import(new URL('device-manager.mjs',root));
let html=await readFile(new URL('index.html',root),'utf8');
// Export index is the mobile review frame; account-access contains the real form.
if(!html.includes('id="login-form"'))html=await readFile(new URL('account-access.html',root),'utf8');
const wallet=await readFile(new URL('wallet.html',root),'utf8');
const settle=()=>new Promise(r=>setTimeout(r,0));
let checks=0;
function check(value,message){assert.ok(value,message);checks++;}
function fixture(content=html,fetcher=null){
 const dom=new JSDOM(content,{url:'https://wallet.invalid/',runScripts:'outside-only'}),w=dom.window;
 w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
 w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
 const requests=[];
 mountDeviceManager(w.document);
 mountAccountRecovery(w.document,fetcher??(async(path,options)=>{requests.push({path,options});return{ok:true,json:async()=>({protocol:'imortal-recovery-ui-v1',available:false})};}));
 return {dom,w,doc:w.document,requests,click:selector=>w.document.querySelector(selector).click()};
}
const f=fixture(),dialog=f.doc.getElementById('account-recovery-dialog');
check(f.doc.querySelector('#login-view .recovery-requirement').textContent.includes('Mandatory requirement: link at least 1 additional device.'),'sign-in displays mandatory linked-device notice');
check(f.doc.querySelector('#register-view .recovery-requirement').textContent.includes('lost, stolen or stops working'),'registration displays loss/theft/damage notice');
check(f.doc.querySelectorAll('.recovery-requirement .recovery-support-notice strong').length===3,'support notice appears in login, registration and recovery');
check([...f.doc.querySelectorAll('.recovery-support-notice')].every(e=>e.textContent.includes('Ethereum V3 wallet-based EVM chains. Bitcoin/Solana recoveries are unavailable.')),'recovery limitations are explicit in every mandatory notice');
f.click('[data-open-recovery="recovery-login"]');await settle();
check(dialog.open,'device sign-in opens');check(!f.doc.getElementById('recovery-login').hidden,'sign-in selected');
check(!f.doc.querySelector('[data-recovery-tab="signin"]'),'duplicate recovery sign-in tab removed');
check(!f.doc.querySelector('.recovery-tabs [data-recovery-tab="setup"]'),'duplicate add-recovery-device tab removed');
check(!f.doc.querySelector('[data-open-recovery="signin"]'),'duplicate enrolled-device login removed');
check(f.doc.getElementById('recovery-timing-explanation').textContent.includes('at least 1 day'),'Devices and recovery shows current minimum policy timeframe');
check(f.doc.querySelector('#recovery-login input[type="password"]')===null,'recovery login has no password');
f.click('[data-open-recovery="setup"]');await settle();
check(!f.doc.getElementById('recovery-setup').hidden,'setup selected');
check(f.doc.getElementById('recovery-setup').textContent.includes('independently verified as final'),'on-chain confirmation required');
check(f.doc.getElementById('recovery-setup').textContent.includes('Not verified here'),'never invent enrolled recovery status');
f.click('[data-recovery-tab="recover"]');
check(!f.doc.querySelector('[data-recovery-method="email"]'),'new replacement-device option removed');
check(!f.doc.querySelector('#recovery-replacement-choice'),'recovery stays on verified linked device');
const conditions=f.doc.querySelector('.recovery-conditions').textContent;
for(const requirement of ['five incorrect code attempts','current registered email','distinct from the lost registration device','both the request and completion stages','security delay','same replacement key','invalidates older sessions','every previously linked device','on-chain recovery permission','Bitcoin/Solana','permanently inaccessible','not connected to this screen'])check(conditions.includes(requirement),`recovery conditions explain ${requirement}`);
check(!f.doc.querySelector('.recovery-conditions').hidden,'conditions are visible without expanding a hidden disclosure');

check(!f.doc.getElementById('recovery-progress-title'),'placeholder recovery status removed from requirements');
check([...dialog.querySelectorAll('[data-native-recovery-action]')].every(e=>e.disabled),'all native mutations disabled');
for(const button of dialog.querySelectorAll('[data-native-recovery-action]'))button.click();await settle();
check(f.requests.length===2&&f.requests[0].path==='/auth/web/recovery/status','only capability read requested');
check(f.requests.every(r=>r.options.method==='GET'&&!r.options.body&&r.options.credentials==='same-origin'&&r.options.redirect==='error'),'no credential/mutation requests');
check(dialog.querySelectorAll('input[type="password"],input[type="file"],textarea').length===0,'no password or key upload fields');
check(dialog.querySelector('#recovery-login-code').maxLength===6&&dialog.querySelector('#recovery-login-code').disabled,'six-digit OTP unavailable without verified native device');
check(f.w.localStorage.length===0,'no recovery state or keys persisted in browser');
f.click('[data-recovery-close]');check(!dialog.open,'close works');
check(f.doc.activeElement===f.doc.querySelector('[data-open-recovery="setup"]'),'focus restored');
f.w.location.hash='register';f.click('[data-open-recovery="recovery-login"]');await settle();
f.click('[data-recovery-email]');await settle();
check(f.w.location.hash==='#login'&&!dialog.open,'return to email selects the login route');
f.dom.window.close();

// Unexpected "success" metadata must never activate native operations.
const unsafe=fixture(html,async()=>({ok:true,json:async()=>({protocol:'imortal-recovery-ui-v1',available:true,onchainGuardianVerified:true})}));
unsafe.click('[data-open-recovery="recover"]');await settle();
check([...unsafe.doc.querySelectorAll('[data-native-recovery-action]')].every(e=>e.disabled),'server availability is not authority');
check(unsafe.doc.getElementById('recovery-service-status').textContent.includes('unavailable'),'unexpected readiness denied');unsafe.w.close();

// Late replies after closing or reopening cannot replace the current notice.
const replies=[];const stale=fixture(html,()=>new Promise(resolve=>replies.push(resolve)));
stale.click('[data-open-recovery="recover"]');stale.click('[data-recovery-close]');stale.click('[data-open-recovery="recovery-login"]');
replies[1]({ok:true,json:async()=>({protocol:'imortal-recovery-ui-v1',available:false})});await settle();
const notice=stale.doc.getElementById('recovery-service-status').textContent;
replies[0]({ok:true,json:async()=>({available:true})});await settle();
check(stale.doc.getElementById('recovery-service-status').textContent===notice,'stale response ignored');stale.w.close();

const offline=fixture(html,async()=>{throw Error('PRIVATE_PROVIDER_REPLY_SENTINEL');});
offline.click('[data-open-recovery="recover"]');await settle();
check(!offline.doc.getElementById('recovery-service-status').textContent.includes('SENTINEL'),'provider errors not displayed');
check([...offline.doc.querySelectorAll('[data-native-recovery-action]')].every(e=>e.disabled),'outage cannot enable recovery');offline.w.close();

const wf=fixture(wallet);const settings=wf.doc.getElementById('settings-dialog');settings.showModal();
wf.click('[data-device-manager]');await settle();
check(settings.open&&wf.doc.getElementById('device-manager').open&&!wf.doc.getElementById('account-recovery-dialog').open,'wallet settings opens compact device popup without recovery navigation');
wf.click('#device-manager [data-close]');check(wf.doc.activeElement===wf.doc.querySelector('[data-device-manager]'),'device popup focus restores to its settings row');
check(wf.doc.querySelector('[data-recovery-email]').textContent==='Back to wallet','signed-in wallet does not offer a misleading login redirect');
check(wf.requests.every(r=>r.options.method==='GET'),'wallet does not submit recovery mutation');wf.w.close();
const ended=fixture();ended.click('[data-open-recovery="recover"]');await settle();
ended.w.dispatchEvent(new ended.w.Event('imortal-session-ended'));
check(!ended.doc.getElementById('account-recovery-dialog').open,'session end closes recovery');
ended.click('[data-open-recovery="recovery-login"]');await settle();
ended.w.dispatchEvent(new ended.w.Event('pagehide'));
check(!ended.doc.getElementById('account-recovery-dialog').open,'page exit closes recovery');ended.w.close();
console.log(`Passed ${checks} account recovery UI checks: navigation, fail-closed readiness, no secret collection, stale responses, wallet integration and focus.`);
