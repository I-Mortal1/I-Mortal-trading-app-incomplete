// Isolated local Chrome context; no keys/accounts/transactions.
import assert from 'node:assert/strict';import {mkdir,writeFile} from 'node:fs/promises';import {resolve} from 'node:path';
const out=resolve(process.argv[2]),base=process.argv[3]||'http://localhost:8094/';await mkdir(out,{recursive:true});
const info=await(await fetch('http://127.0.0.1:9619/json/version')).json(),ws=new WebSocket(info.webSocketDebuggerUrl);await new Promise((ok,no)=>{ws.onopen=ok;ws.onerror=no;});let id=0,session,context;const waiting=new Map(),checks=[];
ws.onmessage=e=>{const m=JSON.parse(e.data),p=waiting.get(m.id);if(p){waiting.delete(m.id);clearTimeout(p.timer);m.error?p.reject(Error(m.error.message)):p.resolve(m.result);}};
const send=(method,params={},sid=session)=>new Promise((resolve,reject)=>{const n=++id,timer=setTimeout(()=>reject(Error('CDP_TIMEOUT')),20000);waiting.set(n,{resolve,reject,timer});ws.send(JSON.stringify({id:n,method,params,...(sid?{sessionId:sid}:{})}));});
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(r.exceptionDetails)throw Error('BROWSER_EVALUATION_FAILED');return r.result.value;}
try{
 context=(await send('Target.createBrowserContext',{},null)).browserContextId;const target=(await send('Target.createTarget',{url:'about:blank',browserContextId:context},null)).targetId;session=(await send('Target.attachToTarget',{targetId:target,flatten:true},null)).sessionId;await send('Page.enable');await send('Runtime.enable');
 for(const [size,width,height] of [['mobile',390,844],['desktop',1440,1000]]){
  await send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:size==='mobile'});await send('Page.navigate',{url:base+'wallet.html?preview=1'});
  const until=Date.now()+15000;while(!await evaluate("document.readyState==='complete'&&document.querySelectorAll('[data-coin-section]').length===7")){if(Date.now()>until)throw Error('COIN_CARDS_NOT_READY');await new Promise(r=>setTimeout(r,100));}
  for(const theme of ['dark','light']){
   await evaluate(`document.documentElement.dataset.theme='${theme}';document.getElementById('coin-about-panel').hidden=false;if(!document.getElementById('coin-dialog').open)document.getElementById('coin-dialog').showModal()`);
   const rows=await evaluate(`Array.from(document.querySelectorAll('[data-coin-section]'),e=>{const s=getComputedStyle(e),p=getComputedStyle(e,'::before'),r=e.getBoundingClientRect();return {section:e.dataset.coinSection,color:s.color,background:s.backgroundColor,shadow:s.boxShadow,inverted:p.filter,opacity:p.opacity,width:r.width}})`);
   for(const r of rows){assert.equal(r.color,theme==='dark'?'rgb(24, 56, 95)':'rgb(255, 255, 255)');assert.equal(r.background,theme==='dark'?'rgba(242, 248, 255, 0.78)':'rgba(16, 41, 71, 0.8)');assert.notEqual(r.shadow,'none');assert.equal(r.inverted,'invert(1)');assert.equal(r.opacity,'0.14');assert.ok(r.width>0&&r.width<=width);checks.push(size+' '+theme+' '+r.section);}
   const shot=await send('Page.captureScreenshot',{format:'png'});await writeFile(resolve(out,size+'-'+theme+'.png'),Buffer.from(shot.data,'base64'));await evaluate("document.getElementById('coin-dialog').close()");
  }
 }
 await writeFile(resolve(out,'browser-acceptance.json'),JSON.stringify({scope:'isolated-browser-appearance-only',passed:true,checks,hardware_acceptance:false,live_unshare_enabled:false},null,2));console.log('28 mobile/desktop, light/dark coin-section appearance checks passed.');
}finally{if(context)await send('Target.disposeBrowserContext',{browserContextId:context},null);ws.close();}
