// Run against an ISOLATED headless Chrome, never a user's normal browser profile.
// Uses only localhost's anonymous wallet preview; no login, signing or payments.
import assert from 'node:assert/strict';
import {mkdir,writeFile} from 'node:fs/promises';
import {resolve} from 'node:path';
const output=resolve(process.argv[2]??'artifacts/recovery-ui-browser-2026-10-21/screens');
await mkdir(output,{recursive:true});
const version=await (await fetch('http://127.0.0.1:9517/json/version',{signal:AbortSignal.timeout(5000)})).json();
const ws=new WebSocket(version.webSocketDebuggerUrl),pending=new Map(),errors=[],posts=[];let next=0,session;
await new Promise((ok,no)=>{ws.onopen=ok;ws.onerror=no;});
ws.onmessage=event=>{const message=JSON.parse(event.data);if(message.id){const p=pending.get(message.id);if(p){pending.delete(message.id);clearTimeout(p.timer);message.error?p.reject(Error(message.error.message)):p.resolve(message.result);}}else if(message.sessionId===session){if(message.method==='Runtime.exceptionThrown')errors.push(message.params.exceptionDetails.text);if(message.method==='Network.requestWillBeSent'&&message.params.request.method==='POST')posts.push(new URL(message.params.request.url).pathname);}};
function send(method,params={},sid=session){return new Promise((resolve,reject)=>{const id=++next,timer=setTimeout(()=>{pending.delete(id);reject(Error('CDP timeout: '+method));},20000);pending.set(id,{resolve,reject,timer});ws.send(JSON.stringify({id,method,params,...(sid?{sessionId:sid}:{})}));});}
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error('Page evaluation failed: '+r.exceptionDetails.text);return r.result.value;}
const sleep=ms=>new Promise(r=>setTimeout(r,ms)),checks=[];
async function check(name,expression){assert.equal(await evaluate(expression),true,name);checks.push(name);}
async function waitFor(expression){const deadline=Date.now()+20000;while(Date.now()<deadline){if(await evaluate(expression))return;await sleep(150);}throw Error('UI did not become ready: '+expression);}
async function click(selector){await evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(e.matches('input,textarea'))e.focus();e.click();})()`);await sleep(120);}
async function shot(name){await sleep(300);const {data}=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await writeFile(resolve(output,name+'.png'),Buffer.from(data,'base64'));}
let context;
try{
 context=(await send('Target.createBrowserContext',{},null)).browserContextId;
 const {targetId}=await send('Target.createTarget',{url:'about:blank',browserContextId:context},null);
 session=(await send('Target.attachToTarget',{targetId,flatten:true},null)).sessionId;
 await send('Runtime.enable');await send('Network.enable');await send('Page.enable');
 for(const [label,width,height,mobile] of [['mobile',390,844,true],['desktop',1440,1000,false]]){
  await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile});
  await send('Page.navigate',{url:'http://localhost:8080/account-access.html#login'});
  await waitFor(`document.getElementById('intro-screen')?.open===true`);
  await shot(label+'-intro');await click('#intro-screen');
  await waitFor(`document.getElementById('intro-screen')?.open===false`);
  await check(label+' sign-in notice visible',`document.querySelector('#login-view .recovery-requirement').textContent.includes('Mandatory requirement: link at least 1 additional device.')`);
  await check(label+' login fits viewport',`document.documentElement.scrollWidth<=innerWidth+1`);
  await shot(label+'-login');
  await click('[data-open-recovery="recover"]');
  await waitFor(`document.getElementById('account-recovery-dialog')?.open===true`);
  await check(label+' recovery fits viewport',`(()=>{const d=document.getElementById('account-recovery-dialog');const r=d.getBoundingClientRect();return r.width<=innerWidth&&r.height<=innerHeight&&d.scrollWidth<=d.clientWidth+1})()`);
  await check(label+' recovery requirements present',`document.querySelector('.recovery-conditions').textContent.includes('every previously linked device')`);
  await check(label+' recovery actions stay disabled',`[...document.querySelectorAll('[data-native-recovery-action]')].every(b=>b.disabled)`);
  await check(label+' availability not fabricated',`document.getElementById('recovery-service-status').textContent.includes('not connected')`);
  await shot(label+'-recovery-light');
  await evaluate(`document.documentElement.dataset.theme='dark'`);await shot(label+'-recovery-dark');
  await evaluate(`document.getElementById('account-recovery-dialog').scrollTop=99999`);
  await check(label+' recovery scroll reaches final actions',`(()=>{const d=document.getElementById('account-recovery-dialog');return d.scrollTop+d.clientHeight>=d.scrollHeight-2})()`);
  await shot(label+'-recovery-bottom');
  await evaluate(`document.getElementById('account-recovery-dialog').close()`);
  await click('[data-open-recovery="recovery-login"]');
  await check(label+' recovery login separate and guarded',`!document.getElementById('recovery-login').hidden&&document.getElementById('recovery-continue').hidden&&document.querySelector('[data-linked-verify]').disabled`);
  await check(label+' recovery login has no password or duplicate tabs',`document.querySelector('#recovery-login input[type="password"]')===null&&document.querySelector('.recovery-tabs [data-recovery-tab="signin"]')===null&&document.querySelector('.recovery-tabs [data-recovery-tab="setup"]')===null`);
  await check(label+' six digit email login blocked until linked device verified',`document.getElementById('recovery-login-code').maxLength===6&&document.getElementById('recovery-login-email').disabled&&document.getElementById('recovery-code-form').hidden`);
  await shot(label+'-recovery-login');
  await evaluate(`document.getElementById('account-recovery-dialog').close()`);
  await click('#register-tab');
  await check(label+' registration notice visible',`!document.getElementById('register-view').hidden&&document.querySelector('#register-view .recovery-requirement').textContent.includes('Mandatory requirement')`);
  await send('Page.navigate',{url:'http://localhost:8080/wallet.html?preview=1'});
  await waitFor(`document.getElementById('wallet-status')?.textContent.includes('fictional holdings')`);
  await click('#open-settings');await click('[data-open-recovery="setup"]');
  await check(label+' wallet recovery accessible',`document.getElementById('account-recovery-dialog').open&&!document.getElementById('recovery-setup').hidden`);
  await shot(label+'-wallet-recovery');
  await evaluate(`document.getElementById('account-recovery-dialog').close()`);
  await click('#open-settings');await click('[data-open-recovery="devices"]');
  await check(label+' linked devices has no fabricated list',`!document.getElementById('recovery-devices').hidden&&document.querySelectorAll('.linked-device-card').length===0&&document.querySelector('[data-linked-management-verify]').disabled`);
  await check(label+' linked devices fits viewport',`(()=>{const d=document.getElementById('account-recovery-dialog');return d.scrollWidth<=d.clientWidth+1&&d.getBoundingClientRect().width<=innerWidth})()`);
  await shot(label+'-linked-devices');
 }
 await send('Page.navigate',{url:'http://localhost:8080/'});
 await waitFor(`document.querySelector('iframe')?.contentDocument?.getElementById('intro-screen')?.open===true`);
 await check('connected entry retains intro and wallet navigation',`document.querySelector('a[href="/wallet.html?preview=1"]')!==null&&document.querySelector('a[href="/account-access.html#login"]')!==null`);
 assert.deepEqual(posts,[],'UI review must not send account or transaction POSTs');
 assert.deepEqual(errors,[],'no unhandled page exceptions');
 checks.push('no account or transaction POSTs','no unhandled browser exceptions');
 await writeFile(resolve(output,'verification.json'),JSON.stringify({scope:'isolated-Chrome-exported-UI-only',passed:checks.length,checks,realEmailSent:false,hardwareTested:false,recoveryActivated:false,signingPerformed:false},null,2)+'\n');
 console.log(`${checks.length} Chrome recovery UI checks passed across mobile and desktop.`);
}finally{
 if(context)await send('Target.disposeBrowserContext',{browserContextId:context},null).catch(()=>{});
 await send('Browser.close',{},null).catch(()=>{});ws.close();
}
