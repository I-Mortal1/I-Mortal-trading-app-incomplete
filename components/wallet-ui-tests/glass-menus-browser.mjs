// Isolated local Chrome context, trusted pointer events; vibration is a test stub.
import assert from 'node:assert/strict';import {mkdir,writeFile}from'node:fs/promises';import{resolve}from'node:path';
const out=resolve(process.argv[2]),base=process.argv[3]||'http://localhost:8097/';await mkdir(out,{recursive:true});
const info=await(await fetch('http://127.0.0.1:9619/json/version')).json(),ws=new WebSocket(info.webSocketDebuggerUrl);await new Promise((ok,no)=>{ws.onopen=ok;ws.onerror=no;});let id=0,sid,context;const pending=new Map(),checks=[];
ws.onmessage=e=>{const m=JSON.parse(e.data),p=pending.get(m.id);if(p){pending.delete(m.id);clearTimeout(p.timer);m.error?p.j(Error(m.error.message)):p.r(m.result);}};
const send=(method,params={},s=sid)=>new Promise((r,j)=>{const n=++id,timer=setTimeout(()=>j(Error('CDP_TIMEOUT '+method)),20000);pending.set(n,{r,j,timer});ws.send(JSON.stringify({id:n,method,params,...(s?{sessionId:s}:{})}));});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error('EVALUATION_FAILED '+r.exceptionDetails.text);return r.result.value;}
async function wait(expression){const end=Date.now()+18000;while(!await evaluate(expression)){if(Date.now()>end)throw Error('NOT_READY '+expression);await sleep(80);}}
async function click(selector){await evaluate(`document.querySelector(${JSON.stringify(selector)}).scrollIntoView({block:'nearest'})`);const r=await evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(selector)}),r=e.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2}})()`);await send('Input.dispatchMouseEvent',{type:'mousePressed',button:'left',clickCount:1,...r});await send('Input.dispatchMouseEvent',{type:'mouseReleased',button:'left',clickCount:1,...r});await sleep(150);}
async function check(name,expression){assert.equal(await evaluate(expression),true,name);checks.push(name);}
try{
 context=(await send('Target.createBrowserContext',{},null)).browserContextId;const target=(await send('Target.createTarget',{url:'about:blank',browserContextId:context},null)).targetId;sid=(await send('Target.attachToTarget',{targetId:target,flatten:true},null)).sessionId;await send('Page.enable');await send('Runtime.enable');
 await send('Page.addScriptToEvaluateOnNewDocument',{source:`window.__uiFeedbackProbe={vibrations:[],tones:0};Object.defineProperty(navigator,'vibrate',{configurable:true,value:ms=>{window.__uiFeedbackProbe.vibrations.push(ms);return true}});if(window.AudioContext){const original=AudioContext.prototype.createOscillator;AudioContext.prototype.createOscillator=function(...a){window.__uiFeedbackProbe.tones++;return original.apply(this,a)}}`});
 await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await send('Page.navigate',{url:base+'wallet.html?preview=1'});await wait(`document.readyState==='complete'&&document.querySelector('.header-right')?.dataset.persistentMounted==='true'`);

 const glass=`(()=>{const e=document.querySelector(SELECTOR),s=getComputedStyle(e);return s.backgroundColor==='rgba(25, 35, 50, 0.12)'&&s.backdropFilter.includes('blur(5px)')&&getComputedStyle(e,'::before').opacity==='0.08'})()`;
 await click('#open-nav-menu');await wait(`!document.getElementById('nav-menu').hidden`);
 await check('quick menu uses clear textured glass',glass.replace('SELECTOR',JSON.stringify('#nav-menu')));
 let shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(out,'quick-menu.png'),Buffer.from(shot.data,'base64'));
 await evaluate(`document.getElementById('nav-menu').hidden=true;document.getElementById('coin-dialog').showModal()`);
 await wait(`document.querySelector('.mobile-persistent-nav').closest('dialog')?.id==='coin-dialog'`);
 await evaluate(`document.getElementById('coin-more-menu').hidden=false`);await sleep(450);
 for(const selector of ['.coin-action-bar','#coin-more','#coin-more-menu','#coin-more-menu button'])await check('coin glass '+selector,glass.replace('SELECTOR',JSON.stringify(selector)));
 await evaluate(`document.documentElement.dataset.theme='light'`);
 await check('coin footer glass survives light theme',glass.replace('SELECTOR',JSON.stringify('.coin-action-bar')));
 shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(out,'coin-actions.png'),Buffer.from(shot.data,'base64'));
 await evaluate(`document.getElementById('coin-dialog').close()`);await click('#open-settings');await wait(`document.getElementById('settings-dialog').open`);await click('[data-device-manager]');await wait(`document.getElementById('device-manager').open`);await sleep(450);
 await check('Link device anchored below scrollable list',`(()=>{const d=document.getElementById('device-manager'),f=d.querySelector('footer'),list=d.querySelector('[data-device-lists]'),s=getComputedStyle(d),r=d.getBoundingClientRect(),b=f.getBoundingClientRect();return r.height>=Math.min(innerHeight*.85,620)-2&&Math.abs(b.bottom-(r.bottom-parseFloat(s.paddingBottom)))<3&&list.getBoundingClientRect().bottom<=b.top+1})()`);
 shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(out,'linked-devices.png'),Buffer.from(shot.data,'base64'));

 await evaluate(`for(const d of document.querySelectorAll('dialog[open]'))d.close()`);
 await send('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});await sleep(200);
 await evaluate(`document.getElementById('nav-menu').hidden=false;document.getElementById('coin-dialog').showModal()`);await sleep(450);
 await check('desktop coin footer keeps glass',glass.replace('SELECTOR',JSON.stringify('.coin-action-bar')));
 await check('desktop quick menu keeps glass',glass.replace('SELECTOR',JSON.stringify('#nav-menu')));
 const report={scope:'isolated-browser-interactions-not-physical-device-acceptance',passed:true,checks,vibration_hardware_tested:false,hardware_attestation_verified:false,live_signing_enabled:false};await writeFile(resolve(out,'acceptance.json'),JSON.stringify(report,null,2));console.log(JSON.stringify(report));
}catch(error){console.log(await evaluate(`JSON.stringify({dialogs:[...document.querySelectorAll('dialog[open]')].map(d=>d.id),menu:document.getElementById('nav-menu').outerHTML,activityHidden:document.getElementById('activity').hidden})`));const shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(out,'failure.png'),Buffer.from(shot.data,'base64'));throw error;}finally{if(context)await send('Target.disposeBrowserContext',{browserContextId:context},null);ws.close();}
