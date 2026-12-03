import test from 'node:test';
import assert from 'node:assert/strict';
import {createWorkerDispatcher} from '../src/native-worker.mjs';
import {createAgentTradingHandler} from '../src/agent-trading-bridge.mjs';
const id='11111111-1111-4111-8111-111111111111',origin='https://wallet.example';
const nativeHost={requestTradingAuthorization:async()=>null};
test('account switch during final release await suppresses old owner status',async()=>{
 let session='owner-A',checks=0;
 const dispatch=createWorkerDispatcher({allowedOrigin:origin,nativeHost,service:{status:async()=>[]},getSession:async()=>session,verifyReleaseCurrent:async()=>{if(++checks===4)session='owner-B';return true;}});
 const reply=await dispatch({sourceOrigin:origin,message:{channel:'imortal.trading.v1',id,method:'status'}});
 assert.equal(reply.ok,false);assert.equal(reply.error,'AUTHENTICATED_NATIVE_SESSION_REQUIRED');assert.equal(Object.hasOwn(reply,'result'),false);
});
test('agent owner-context change during service call suppresses old status',async()=>{
 let session='owner-A';
 const dispatch=createAgentTradingHandler({allowedOrigin:origin,nativeHost,getSession:async()=>session,service:{status:async()=>{session='owner-B';return [];}}});
 const reply=await dispatch({message:{channel:'imortal.agent.v1',id,method:'status'}});
 assert.equal(reply.ok,false);assert.equal(reply.error,'AUTHENTICATED_NATIVE_SESSION_REQUIRED');assert.equal(Object.hasOwn(reply,'result'),false);
});
test('stable opaque session still releases valid read-only status',async()=>{
 const session=Object.freeze({});
 const dispatch=createWorkerDispatcher({allowedOrigin:origin,nativeHost,service:{status:async()=>[]},getSession:async()=>session,verifyReleaseCurrent:async()=>true});
 const reply=await dispatch({sourceOrigin:origin,message:{channel:'imortal.trading.v1',id,method:'status'}});
 assert.equal(reply.ok,true);assert.deepEqual(reply.result,[]);
});
test('publication session errors return only a fixed public code',async()=>{
 let reads=0;
 const dispatch=createWorkerDispatcher({allowedOrigin:origin,nativeHost,service:{status:async()=>[]},getSession:async()=>{if(++reads===3)throw Error('SYNTHETIC_PRIVATE_DIAGNOSTIC');return 'owner-A';},verifyReleaseCurrent:async()=>true});
 const reply=await dispatch({sourceOrigin:origin,message:{channel:'imortal.trading.v1',id,method:'status'}});
 assert.equal(reply.error,'AUTHENTICATED_NATIVE_SESSION_REQUIRED');assert(!JSON.stringify(reply).includes('SYNTHETIC_PRIVATE_DIAGNOSTIC'));
});
test('agent publication session errors expose no provider diagnostics',async()=>{
 let reads=0;
 const dispatch=createAgentTradingHandler({allowedOrigin:origin,nativeHost,service:{status:async()=>[]},getSession:async()=>{if(++reads===2)throw Error('SYNTHETIC_PRIVATE_DIAGNOSTIC');return 'owner-A';}});
 const reply=await dispatch({message:{channel:'imortal.agent.v1',id,method:'status'}});
 assert.equal(reply.error,'AUTHENTICATED_NATIVE_SESSION_REQUIRED');assert(!JSON.stringify(reply).includes('SYNTHETIC_PRIVATE_DIAGNOSTIC'));
});
const tick=()=>new Promise(resolve=>setImmediate(resolve));
async function browser(query,run){
 const previous=globalThis.window,previousCustom=globalThis.CustomEvent;
 if(!globalThis.CustomEvent)globalThis.CustomEvent=class extends Event{constructor(name,{detail}={}){super(name);this.detail=detail;}};
 const scope=new EventTarget(),messages=[];let listener;
 scope.CustomEvent=globalThis.CustomEvent;
 scope.chrome={webview:{addEventListener(_name,fn){listener=fn;},postMessage(value){messages.push(value);}}};
 globalThis.window=scope;
 try{
  const bridge=await import('../../account-authentication-host/wwwroot/native-trading-bridge.mjs?'+query);
  await run({scope,messages,bridge,respond(message,result){listener({data:{channel:message.channel,id:message.id,ok:true,result}});}});
 }finally{if(previous===undefined)delete globalThis.window;else globalThis.window=previous;if(previousCustom===undefined)delete globalThis.CustomEvent;else globalThis.CustomEvent=previousCustom;}
}
const enrollment=()=>({ownerDeviceId:'device',deviceAuthenticated:true,paperReady:true,liveEnrollmentReady:true,liveAuthorized:false,expiresAt:1000});
test('account access loss rejects pending status and ignores its late result',async()=>browser('I_Mortal_context_loss',async({scope,messages,bridge,respond})=>{
 const outcome=bridge.nativeTradingRequest('status',{}).then(()=> 'resolved',error=>error.code);
 scope.dispatchEvent(new Event('imortal-account-access-lost'));
 assert.equal(await outcome,'ACCOUNT_CONTEXT_CHANGED');respond(messages[0],[]);await tick();assert.equal(await outcome,'ACCOUNT_CONTEXT_CHANGED');assert.equal(messages.length,1);
}));
test('page closure suppresses late enrollment readiness and unavailable events',async()=>browser('I_Mortal_context_close',async({scope,messages,respond})=>{
 let ready=0,unavailable=0;scope.addEventListener('imortal-trading-device-ready',()=>ready++);scope.addEventListener('imortal-trading-device-unavailable',()=>unavailable++);
 scope.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail:{accountId:'public-A'}}));
 assert.equal(messages.length,1);scope.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail:{accountId:'public-B'}}));scope.dispatchEvent(new Event('pagehide'));await tick();respond(messages[0],enrollment());await tick();
 assert.equal(ready,0);assert.equal(unavailable,0);assert.equal(messages.length,1);
}));
test('a new loaded session for the same public account rechecks enrollment',async()=>browser('I_Mortal_context_reload',async({scope,messages,respond})=>{
 let ready=0;scope.addEventListener('imortal-trading-device-ready',()=>ready++);
 for(let index=0;index<2;index++){
  scope.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail:{accountId:'public-A'}}));
  assert.equal(messages.length,index+1);respond(messages[index],enrollment());await tick();assert.equal(ready,index+1);
 }
}));
test('overlapping loaded accounts attempt enrollment only for the latest queued context',async()=>browser('I_Mortal_context_queue',async({scope,messages,respond})=>{
 let ready=0;scope.addEventListener('imortal-trading-device-ready',()=>ready++);
 for(const accountId of ['public-A','public-B','public-C'])scope.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail:{accountId}}));
 await tick();assert.equal(messages.length,2);assert.equal(ready,0);
 respond(messages[0],enrollment());await tick();assert.equal(ready,0);
 respond(messages[1],enrollment());await tick();assert.equal(ready,1);assert.equal(messages.length,2);
}));
test('advisory account labels are never read as native session identity',async()=>browser('I_Mortal_context_advisory',async({scope,messages,respond})=>{
 let calls=0;const detail={};Object.defineProperty(detail,'accountId',{get(){calls++;throw Error('active account label');}});
 scope.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail}));
 assert.equal(calls,0);assert.equal(messages.length,1);respond(messages[0],enrollment());await tick();assert.equal(calls,0);
}));
