// Isolated Chrome only. Local demo pages; no credentials, signing or account POSTs.
import assert from'node:assert/strict';import{mkdir,writeFile}from'node:fs/promises';import{resolve}from'node:path';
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
  for(const page of ['wallet.html?preview=1','account-access.html','performance.html?preview=1','recovery-walkthrough.html']){
   await send('Page.navigate',{url:'http://localhost:8080/'+page});await waitFor(`document.readyState==='complete'&&document.querySelector('link[href*="ui-theme.css"]')!==null`);
   if(page==='account-access.html'){await evaluate(`(()=>{document.getElementById('intro-video')?.pause();document.getElementById('intro-screen')?.close();document.body.classList.remove('intro-playing');})()`);}
   for(const theme of ['dark','light']){
    await evaluate(`(()=>{localStorage.setItem('imortal-ui-theme',${JSON.stringify(theme)});window.dispatchEvent(new StorageEvent('storage',{key:'imortal-ui-theme',newValue:${JSON.stringify(theme)}}));document.documentElement.dataset.theme=${JSON.stringify(theme)};})()`);await sleep(150);
    const prefix=label+' '+page+' '+theme;
    await check(prefix+' theme wash',`getComputedStyle(document.documentElement).getPropertyValue('--ui-wash').includes(${JSON.stringify(theme==='dark'?'35,55,78':'253,254,255')})`);
    const selector=page.startsWith('wallet')||page.startsWith('performance')?'.wallet-background':page==='account-access.html'?'.site-background':'body';
    await check(prefix+' inverted image',`(()=>{const s=getComputedStyle(document.querySelector(${JSON.stringify(selector)}));return s.backgroundImage.includes('background1.png')&&s.backgroundBlendMode.includes('difference');})()`);
    await check(prefix+' contrast',`getComputedStyle(document.body).color===${JSON.stringify(theme==='dark'?'rgb(243, 247, 255)':'rgb(24, 56, 95)')}`);
    if(page==='account-access.html'){
     await check(prefix+' intro remains black',`(()=>{const e=document.getElementById('intro-screen'),s=getComputedStyle(e);return s.backgroundColor==='rgb(0, 0, 0)'&&s.backgroundImage==='none';})()`);
     await check(prefix+' support notice is bold maroon',`(()=>{const e=document.querySelector('#login-view .recovery-support-notice strong'),s=getComputedStyle(e);return e.textContent.includes('Bitcoin/Solana recoveries are unavailable.')&&s.color==='rgb(128, 0, 0)'&&Number(s.fontWeight)>=700;})()`);
    }
    if(page.startsWith('wallet')){
     for(const dialog of ['settings-dialog','search-dialog','swap-dialog']){
      await evaluate(`document.getElementById(${JSON.stringify(dialog)}).showModal()`);
      await check(prefix+' '+dialog+' texture',`(()=>{const s=getComputedStyle(document.getElementById(${JSON.stringify(dialog)}));return s.backgroundImage.includes('background1.png')&&s.backgroundBlendMode.includes('difference');})()`);
      if(dialog==='settings-dialog'){const{data}=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(output,label+'-'+theme+'-settings.png'),Buffer.from(data,'base64'));}
      await evaluate(`document.getElementById(${JSON.stringify(dialog)}).close()`);
     }
     await writeFile(resolve(output,label+'-'+theme+'-icon-state.json'),JSON.stringify(await evaluate(`(()=>{const e=document.querySelector('.carousel-action .icon'),p=e.querySelector('path'),box=e.getBoundingClientRect();return {html:e.outerHTML,color:getComputedStyle(e).color,stroke:getComputedStyle(e).stroke,pathStroke:getComputedStyle(p).stroke,display:getComputedStyle(e).display,visibility:getComputedStyle(e).visibility,opacity:getComputedStyle(e).opacity,box:{x:box.x,y:box.y,width:box.width,height:box.height},parent:getComputedStyle(e.parentElement).color};})()`),null,2));
     await check(prefix+' logos unchanged',`getComputedStyle(document.querySelector('.brand img')).filter==='none'`);
     await check(prefix+' carousel icons stay legible',`(()=>{const e=document.querySelector('.carousel-action .icon');return e&&e.querySelector('path')&&getComputedStyle(e).color==='rgb(24, 56, 95)';})()`);
    }
    const{data}=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(output,label+'-'+theme+'-'+page.split('.')[0]+'.png'),Buffer.from(data,'base64'));
   }
  }
 }
 await writeFile(resolve(output,'verification.json'),JSON.stringify({scope:'local-demo-inverted-theme-browser-software',passed:checks.length,checks,realAccountUsed:false,liveRecoveryEnabled:false},null,2)+'\n');console.log(checks.length+' inverted-theme mobile/desktop browser checks passed.');
}finally{if(context)await send('Target.disposeBrowserContext',{browserContextId:context},null).catch(()=>{});await send('Browser.close',{},null).catch(()=>{});ws.close();}
