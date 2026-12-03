import assert from 'node:assert/strict';
import test from 'node:test';

const redirects=[];
globalThis.location={search:'',replace:path=>redirects.push(path)};
globalThis.window=Object.assign(new EventTarget(),{CustomEvent});
const {walletRequest}=await import('../account-authentication-host/wwwroot/wallet-api.mjs');
const tick=()=>new Promise(resolve=>setImmediate(resolve));

test('a retired CSRF body cannot seed the replacement session',async()=>{
 const oldToken=Promise.withResolvers(),posts=[];
 let csrfReads=0;
 globalThis.fetch=async(path,options)=>{
  if(path==='/auth/web/csrf')return ++csrfReads===1
   ?{ok:true,json:()=>oldToken.promise}:Response.json({token:'fresh'});
  posts.push(options.headers['X-CSRF-Token']);
  return Response.json({owner:'new'});
 };
 const old=walletRequest('/auth/web/wallet');
 const denied=assert.rejects(old,{name:'AbortError'});
 await tick();
 window.dispatchEvent(new Event('imortal-session-ended'));
 assert.deepEqual(await walletRequest('/auth/web/wallet'),{owner:'new'});
 oldToken.resolve({token:'old'});
 await denied;
 assert.deepEqual(await walletRequest('/auth/web/wallet'),{owner:'new'});
 assert.deepEqual(posts,['fresh','fresh']);
});

test('a late 401 with no caller signal cannot redirect a newer session',async()=>{
 const late=Promise.withResolvers();
 let obsoleteSignal,posts=0;
 globalThis.fetch=async(path,options)=>{
  if(path==='/auth/web/csrf')return Response.json({token:'after-hide'});
  if(++posts===1){obsoleteSignal=options.signal;return late.promise;}
  assert.equal(options.headers['X-CSRF-Token'],'after-hide');
  return Response.json({owner:'current'});
 };
 const previous=walletRequest('/auth/web/wallet');
 const denied=assert.rejects(previous,{name:'AbortError'});
 await tick();
 window.dispatchEvent(new Event('pagehide'));
 assert.equal(obsoleteSignal.aborted,true);
 late.resolve(new Response(null,{status:401}));
 await denied;
 assert.deepEqual(redirects,[]);
 assert.deepEqual(await walletRequest('/auth/web/wallet'),{owner:'current'});
});

for(const success of [true,false]){
 test(`session loss during ${success?'success':'error'} body decoding retires the result`,async()=>{
  const body=Promise.withResolvers();
  globalThis.fetch=async path=>path==='/auth/web/csrf'?Response.json({token:'fixture'}):
   {status:success?200:409,ok:success,json:()=>body.promise};
  const request=walletRequest('/auth/web/wallet');
  const denied=assert.rejects(request,{name:'AbortError'});
  await tick();
  window.dispatchEvent(new Event('imortal-account-access-lost'));
  body.resolve({message:'old response'});
  await denied;
 });
}
