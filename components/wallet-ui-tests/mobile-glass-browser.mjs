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

 await check('glass tint is translucent',`getComputedStyle(document.querySelector('.mobile-persistent-nav')).backgroundColor==='rgba(25, 35, 50, 0.12)'`);
 await check('light blur preserves underlying content',`getComputedStyle(document.querySelector('.mobile-persistent-nav')).backdropFilter.includes('blur(5px)')`);
 await check('original texture retained as a faint layer',`getComputedStyle(document.querySelector('.mobile-persistent-nav'),'::before').opacity==='0.08'&&getComputedStyle(document.querySelector('.mobile-persistent-nav'),'::before').backgroundImage!=='none'`);
 await evaluate(`(()=>{const p=document.createElement('div');p.id='glass-test-underlay';p.style.cssText='position:fixed;inset:auto 0 0;height:110px;background:repeating-linear-gradient(90deg,#c54848 0 48px,#4596c4 48px 96px);z-index:0;pointer-events:none';document.body.append(p)})()`);
 let shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(out,'glass-over-content.png'),Buffer.from(shot.data,'base64'));
 await evaluate(`document.getElementById('glass-test-underlay').remove()`);
 shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(out,'wallet-glass.png'),Buffer.from(shot.data,'base64'));

 await click('#open-settings');await wait(`document.getElementById('settings-dialog').open`);
 await check('glass persists above Settings',`getComputedStyle(document.querySelector('.mobile-persistent-nav')).backgroundColor==='rgba(25, 35, 50, 0.12)'`);
 await evaluate(`document.documentElement.dataset.theme='light'`);
 await check('glass survives light theme',`getComputedStyle(document.querySelector('.mobile-persistent-nav')).backgroundColor==='rgba(25, 35, 50, 0.12)'`);
 const report={scope:'isolated-browser-interactions-not-physical-device-acceptance',passed:true,checks,vibration_hardware_tested:false,hardware_attestation_verified:false,live_signing_enabled:false};await writeFile(resolve(out,'acceptance.json'),JSON.stringify(report,null,2));console.log(JSON.stringify(report));
}catch(error){console.log(await evaluate(`JSON.stringify({dialogs:[...document.querySelectorAll('dialog[open]')].map(d=>d.id),menu:document.getElementById('nav-menu').outerHTML,activityHidden:document.getElementById('activity').hidden})`));const shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(out,'failure.png'),Buffer.from(shot.data,'base64'));throw error;}finally{if(context)await send('Target.disposeBrowserContext',{browserContextId:context},null);ws.close();}
