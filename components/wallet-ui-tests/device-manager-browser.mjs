// Isolated Chrome only. Local demo pages; no credentials, signing or account POSTs.
import assert from'node:assert/strict';import{mkdir,writeFile}from'node:fs/promises';import{resolve}from'node:path';
const base=process.argv[3]??'http://localhost:8084/';
const output=resolve(process.argv[2]);await mkdir(output,{recursive:true});
const version=await(await fetch('http://127.0.0.1:9517/json/version')).json(),ws=new WebSocket(version.webSocketDebuggerUrl),pending=new Map();let id=0,session,context;const checks=[];
await new Promise((ok,no)=>{ws.onopen=ok;ws.onerror=no;});ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id&&pending.has(m.id)){const p=pending.get(m.id);pending.delete(m.id);clearTimeout(p.timer);m.error?p.reject(Error(m.error.message)):p.resolve(m.result);}};
function send(method,params={},sid=session){return new Promise((resolve,reject)=>{const n=++id,timer=setTimeout(()=>reject(Error('CDP_TIMEOUT '+method)),20000);pending.set(n,{resolve,reject,timer});ws.send(JSON.stringify({id:n,method,params,...(sid?{sessionId:sid}:{})}));});}
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.text);return r.result.value;}
const sleep=n=>new Promise(r=>setTimeout(r,n));async function waitFor(s){const until=Date.now()+15000;while(Date.now()<until){if(await evaluate(s))return;await sleep(100);}throw Error('NOT_READY '+s);}
async function check(n,s){assert.equal(await evaluate(s),true,n);checks.push(n);}
try{
 context=(await send('Target.createBrowserContext',{},null)).browserContextId;
 const target=(await send('Target.createTarget',{url:'about:blank',browserContextId:context},null)).targetId;
 session=(await send('Target.attachToTarget',{targetId:target,flatten:true},null)).sessionId;await send('Page.enable');await send('Runtime.enable');
 for(const [label,width,height]of [['mobile',390,844],['desktop',1440,1000]]){
  await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:label==='mobile'});
  await send('Page.navigate',{url:base+'wallet.html?preview=1'});
  await waitFor(`document.readyState==='complete'&&!!document.getElementById('device-manager')`);
  for(const theme of ['dark','light']){
   await evaluate(`document.documentElement.dataset.theme='${theme}';document.getElementById('open-settings').click();document.querySelector('[data-device-manager]').click()`);
   await check(label+theme+' single settings entry',`document.querySelectorAll('[data-device-manager]').length===1`);
   await check(label+theme+' manager visible',`document.getElementById('device-manager').open`);
   await check(label+theme+' popup fits viewport',`(()=>{const r=document.getElementById('device-manager').getBoundingClientRect();return r.top>=0&&r.bottom<=innerHeight&&r.left>=0&&r.right<=innerWidth})()`);
   await check(label+theme+' dark footer shadow',`(()=>{const s=getComputedStyle(document.querySelector('#device-manager footer'));return s.backgroundImage.includes('background1')&&s.boxShadow!=='none'})()`);
   await evaluate(`document.querySelector('#device-manager [data-link]').click()`);
   await check(label+theme+' QR picker visible',`!document.querySelector('[data-pairing]').hidden&&document.querySelector('[data-list]').hidden`);
   await check(label+theme+' shared withdrawal and migration disclosure',`!document.querySelector('[data-shared-policy]').hidden&&document.querySelector('[data-shared-policy]').textContent.includes('Both accounts must approve withdrawals')&&document.querySelector('[data-shared-policy]').textContent.includes('migration')`);
   await check(label+theme+' both QR choices',`!document.querySelector('[data-generate]').disabled&&!document.querySelector('[data-scan]').disabled`);
   await evaluate(`document.querySelector('[data-generate]').click()`);
   await check(label+theme+' no fake QR enrollment',`document.querySelector('[data-generated]').hidden&&document.querySelector('[data-status]').textContent.includes('not connected')`);
   await sleep(200);const shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(output,label+'-'+theme+'.png'),Buffer.from(shot.data,'base64'));
   await evaluate(`document.querySelector('#device-manager [data-close]').click();document.getElementById('settings-dialog').close()`);
  }
 }
 await send('Page.navigate',{url:base+'account-access.html'});await waitFor(`document.readyState==='complete'&&!!document.getElementById('device-manager')`);
 await evaluate(`document.getElementById('intro-video')?.pause();document.getElementById('intro-screen')?.close();document.querySelector('.qr-open').click()`);
 await check('login opens shared host QR popup',`document.getElementById('device-manager').open&&!document.getElementById('qr-dialog').open`);
 await check('login does not use reverse invitation copy',`document.querySelector('[data-status]').textContent.includes('computer or phone you want to link')`);
 await writeFile(resolve(output,'checks.json'),JSON.stringify(checks,null,2));console.log('Passed '+checks.length+' isolated Chrome linked-device layout and fail-closed QR checks.');
}finally{if(context)await send('Target.disposeBrowserContext',{browserContextId:context},null).catch(()=>{});await send('Browser.close',{},null).catch(()=>{});ws.close();}
