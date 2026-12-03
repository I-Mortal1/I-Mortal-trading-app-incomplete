// Run against an ISOLATED headless Chrome, never a user's normal browser profile.
// Uses only localhost's anonymous wallet preview; no login, signing or payments.
import assert from 'node:assert/strict';
import {mkdir,writeFile} from 'node:fs/promises';
import {resolve} from 'node:path';
const output=resolve(process.argv[2]??'artifacts/security-completion-2026-10-16/browser');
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
 await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
 await send('Emulation.setTouchEmulationEnabled',{enabled:true});
 await send('Page.navigate',{url:'https://localhost:7443/wallet.html?preview=1&review=security-completion'});
 await waitFor(`document.getElementById('wallet-status')?.textContent.includes('No funds')`);
 await check('mobile viewport has no horizontal page overflow','document.documentElement.scrollWidth<=innerWidth+1');
 await check('mobile controls are fixed above the page',`getComputedStyle(document.querySelector('.header-right')).position==='fixed'`);
 await check('wallet address remains unprovisioned and cannot copy invented address',`document.getElementById('copy-wallet-address').disabled`);
 await shot('mobile-wallet');
 for(const action of ['buy','send','receive','sell']){
  await click(`[data-action="${action}"]`);await check(action+' opens in-page',`document.getElementById('transaction-dialog').open`);
  await check(action+' dialog fits mobile width',`document.getElementById('transaction-dialog').getBoundingClientRect().width<=innerWidth`);
  await evaluate(`document.getElementById('transaction-dialog').close()`);
 }
 await click('#swap-focus');await check('swap opens in-page',`document.getElementById('swap-dialog').open`);
 await click('#sell-amount');await waitFor(`document.querySelector('#swap-dialog .bankr-keyboard.is-open')!==null`);
 await check('mobile custom keyboard suppresses native numeric keyboard',`document.getElementById('sell-amount').inputMode==='none'`);
 await shot('mobile-swap-keyboard');await evaluate(`document.getElementById('swap-dialog').close()`);
 await click('#open-settings');await check('settings opens',`document.getElementById('settings-dialog').open`);await shot('mobile-settings');
 await click('[data-setting="theme"]');await click('[data-theme-choice="dark"]');await check('dark theme applies',`document.documentElement.dataset.theme==='dark'`);
 await click('[data-theme-choice="light"]');await check('light theme applies',`document.documentElement.dataset.theme==='light'`);
 await evaluate(`document.getElementById('settings-detail-dialog').close();document.getElementById('settings-dialog').close()`);
 await click('#open-market-search');await check('market search opens',`document.getElementById('search-dialog').open`);
 await click('#wallet-search');await waitFor(`document.querySelector('#search-dialog .bankr-keyboard.is-open')!==null`);
 await check('search input uses custom mobile keyboard',`document.getElementById('wallet-search').inputMode==='none'`);
 await shot('mobile-search-keyboard');await evaluate(`document.getElementById('search-dialog').close()`);
 await click('#inference-open');await check('inference stays in wallet',`!document.getElementById('inference-account').hidden&&location.hash==='#inference'`);
 await click('[data-view="home"]');await check('home returns to wallet',`!document.getElementById('wallet-home').hidden`);
 await send('Page.navigate',{url:'https://localhost:7443/performance.html?preview=1'});
 await waitFor(`document.querySelectorAll('[data-range]').length===6`);
 for(const range of ['1h','1d','1w','1m','1y','all']){
  await click(`[data-range="${range}"]`);await check(range+' selection works',`document.querySelector('[data-range="${range}"]').getAttribute('aria-pressed')==='true'`);
 }
 await shot('mobile-performance');
 await send('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
 await send('Page.navigate',{url:'https://localhost:7443/wallet.html?preview=1'});
 await waitFor(`document.getElementById('wallet-status')?.textContent.includes('No funds')`);
 await check('desktop viewport has no horizontal overflow','document.documentElement.scrollWidth<=innerWidth+1');
 await click('#swap-focus');await click('#sell-amount');await check('desktop has no custom mobile keyboard',`!document.querySelector('#swap-dialog .bankr-keyboard.is-open')`);
 await evaluate(`document.getElementById('swap-dialog').close()`);await shot('desktop-wallet');
 assert.deepEqual(posts.filter(p=>p.startsWith('/auth/')),[],'preview must not submit account mutations');
 await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
 await send('Page.navigate',{url:'https://localhost:7443/'});
 await waitFor(`document.getElementById('intro-screen')?.open===true`);
 await check('intro stays black with light preference',`getComputedStyle(document.getElementById('intro-screen')).backgroundColor==='rgb(0, 0, 0)'`);
 await shot('mobile-intro');await click('#intro-screen');await waitFor(`document.getElementById('intro-screen')?.open===false`);
 await waitFor(`document.getElementById('login-view')?.hidden===false&&!document.querySelector('#login-form button[type=submit]').disabled`);
 await check('login fits mobile width','document.documentElement.scrollWidth<=innerWidth+1');await shot('mobile-login');
 await click('#register-tab');await check('registration opens without submitting credentials',`!document.getElementById('register-view').hidden`);
 await check('registration explains required device setup',`document.getElementById('register-view').textContent.includes('verified device setup')`);
 await check('registration password stays masked',`document.getElementById('register-password').type==='password'`);
 await shot('mobile-registration');
 assert.deepEqual(posts.filter(p=>p.startsWith('/auth/')&&p!=='/auth/web/session'),[],'browsing account screens must not create accounts or submit credentials');
 assert.deepEqual(errors,[],'no unhandled application exceptions');
 checks.push('no account POSTs from anonymous preview','no unhandled browser exceptions');
 await writeFile(resolve(output,'verification.json'),JSON.stringify({checks,passed:checks.length,realCameraTested:false,realSigningTested:false,fixture:'isolated anonymous preview',hardwareAttestationTested:false},null,2)+'\n');
 console.log(`${checks.length} real Chrome mobile/desktop checks passed. No login or funded operation used.`);
}finally{
 if(context)await send('Target.disposeBrowserContext',{browserContextId:context},null).catch(()=>{});
 await send('Browser.close',{},null).catch(()=>{});ws.close();
}
