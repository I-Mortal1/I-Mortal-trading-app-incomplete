import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://wallet.example/wallet.html',runScripts:'outside-only'}),w=dom.window;
for(const name of ['window','document','MutationObserver','location','CustomEvent','Event'])globalThis[name]=name==='window'?w:w[name];
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
const $=id=>document.getElementById(id),tick=()=>new Promise(r=>setTimeout(r,0));
let listener,held=[],redirected=null,csrfRequests=0,holdEnrollment=false,heldEnrollment=[],readyEvents=0;
w.addEventListener('imortal-trading-device-ready',()=>readyEvents++);
globalThis.location={search:'',replace:path=>{redirected=path;}};
w.chrome={webview:{addEventListener:(_,callback)=>listener=callback,postMessage:message=>{
 let ok=true,error,result={};
 if(message.method==='bankr-chat'){
  if(message.payload.message==='auth-loss'){ok=false;error='AUTHENTICATED_NATIVE_SESSION_REQUIRED';}
  else result={reply:'PRIVATE ACCOUNT CHAT',proposal:{kind:'transaction',action:'send',network:'Ethereum',asset:'native',amount:'0.1',recipient:'0x2222222222222222222222222222222222222222'}};
 }else if(message.method==='enroll')result={deviceAuthenticated:true};
 const deliver=()=>listener({data:{channel:message.channel,id:message.id,ok,error,result}});
 if(message.method==='enroll'&&holdEnrollment){heldEnrollment.push(deliver);return;}
 if(message.method==='bankr-chat'&&message.payload.message==='hold'){held.push(deliver);return;}
 queueMicrotask(deliver);
}}};
globalThis.fetch=async url=>{
 if(url==='/exchange-catalog.json')return{ok:true,json:async()=>JSON.parse(await readFile(new URL('exchange-catalog.json',root),'utf8'))};
 if(url==='/auth/web/csrf'){csrfRequests++;return{ok:true,json:async()=>({token:'synthetic-csrf'})};}
 return{ok:false,status:401};
};
await import(new URL('bankr-chat.js',root));
// Wait for the asynchronous catalog fixture, rather than racing disk I/O with
// two timer ticks and mistaking its public welcome message for retained chat.
for(let attempt=0;!$('bankr-messages').textContent.includes('Ask about your trades')&&attempt<200;attempt++)await new Promise(resolve=>setTimeout(resolve,10));
assert.match($('bankr-messages').textContent,/Ask about your trades/);
const {nativeTradingRequest}=await import(new URL('native-trading-bridge.mjs?v=key-isolation-20261015',root));
const {walletRequest}=await import(new URL('wallet-api.mjs',root));
async function send(message){$('bankr-message').value=message;$('bankr-form').dispatchEvent(new w.Event('submit',{cancelable:true}));await tick();await tick();}
$('bnkr-open').click();await send('hello');assert.match($('bankr-messages').textContent,/PRIVATE ACCOUNT CHAT/);assert.equal($('bankr-review').hidden,false);
const pending=nativeTradingRequest('bankr-chat',{message:'hold'}).then(()=>({resolved:true}),error=>error);await tick();
await send('auth-loss');
assert.equal($('bankr-messages').children.length,0,'authentication loss clears old chat');
assert.equal($('bankr-review').hidden,true);assert.equal($('bankr-message').value,'');
assert.equal((await pending).code,'AUTHENTICATED_NATIVE_SESSION_REQUIRED');
held.shift()();await tick();assert.equal($('bankr-messages').children.length,0,'late native reply stays discarded');
const switched=nativeTradingRequest('bankr-chat',{message:'hold'}).then(()=>({resolved:true}),error=>error);await tick();
w.dispatchEvent(new w.CustomEvent('imortal-account-loaded',{detail:{accountId:'another-account'}}));
assert.equal((await switched).code,'ACCOUNT_CONTEXT_CHANGED');held.shift()();await tick();
await send('hello');assert.match($('bankr-messages').textContent,/PRIVATE ACCOUNT CHAT/);
await assert.rejects(walletRequest('/auth/web/wallet'),/Sign in/);
assert.equal(redirected,'/#login');assert.equal($('bankr-messages').children.length,0);
await assert.rejects(walletRequest('/auth/web/wallet'),/Sign in/);assert.equal(csrfRequests,2,'401 discards the previous CSRF cache');
holdEnrollment=true;w.dispatchEvent(new w.CustomEvent('imortal-account-loaded',{detail:{accountId:'lost-account'}}));await tick();
const readyBefore=readyEvents;assert.equal(heldEnrollment.length,1);
w.dispatchEvent(new w.CustomEvent('imortal-account-access-lost',{detail:{code:'AUTHENTICATED_NATIVE_SESSION_REQUIRED'}}));
heldEnrollment.shift()();await tick();await tick();assert.equal(readyEvents,readyBefore,'stale enrollment cannot publish device readiness');
await send('hello');w.dispatchEvent(new w.Event('pagehide'));assert.equal($('bankr-messages').children.length,0,'pagehide clears private chat DOM');
w.close();console.log('Passed browser context-loss checks: native failure, pending cancellation, late replies, account switch, HTTP 401 and CSRF reset. Synthetic transports only.');
