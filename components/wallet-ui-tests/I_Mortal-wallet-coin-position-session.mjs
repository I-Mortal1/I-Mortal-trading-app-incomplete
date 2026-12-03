import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';

const web=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const source=readFileSync(new URL('wallet-coin-detail.js',web),'utf8');
const start=source.indexOf('function retirePosition(){');
const end=source.indexOf("window.addEventListener('imortal-coin-detail-open'",start);
assert.ok(start>=0&&end>start);
const display={},redirects=[],requests=[];
globalThis.window=Object.assign(new EventTarget(),{CustomEvent});
globalThis.location={search:'',replace:path=>redirects.push(path)};
globalThis.fetch=async(path,options)=>{
 if(path==='/auth/web/csrf')return Response.json({token:'fixture'});
 assert.equal(path,'/auth/web/coin-position');
 const reply=Promise.withResolvers();
 requests.push({reply,signal:options.signal,key:JSON.parse(options.body).key});
 return reply.promise;
};
const {walletRequest,previewMode}=await import(new URL('wallet-api.mjs',web));
// Exercise the exact account-position logic independently of chart rendering.
const makeFixture=new Function('walletRequest','previewMode','display',`
 let token={detailKey:'first'},position=null,positionRequest=null,positionAccountAvailable=true;
 const dialog={open:true},metric=(id,value)=>{display[id]=value;};
 const renderPosition=()=>{display.balance=position?.balance??null;};
 ${source.slice(start,end)}
 return {accountPosition,select:key=>{token={detailKey:key};}};
`);
const fixture=makeFixture(walletRequest,previewMode,display);
const tick=()=>new Promise(resolve=>setImmediate(resolve));

test('a late position 401 cannot redirect a restored account or overwrite its balance',async()=>{
 const previous=fixture.accountPosition();
 await tick();
 const [old]=requests;
 assert.equal(old.key,'first');
 window.dispatchEvent(new Event('imortal-account-access-lost'));
 assert.equal(old.signal.aborted,true);
 assert.equal(display.balance,null);
 window.dispatchEvent(new Event('imortal-account-loaded'));
 await tick();
 const current=requests[1];
 old.reply.resolve(new Response(null,{status:401}));
 await previous;
 assert.deepEqual(redirects,[]);
 assert.equal(current.signal.aborted,false);
 current.reply.resolve(Response.json({balance:4,message:'Current position'}));
 await tick();
 assert.equal(display.balance,4);
});

test('token replacement and pagehide suppress older results and disable background position reads',async()=>{
 const previous=fixture.accountPosition();
 await tick();
 const old=requests.at(-1);
 fixture.select('second');
 const next=fixture.accountPosition();
 await tick();
 const current=requests.at(-1);
 assert.equal(old.signal.aborted,true);
 assert.equal(current.key,'second');
 old.reply.resolve(Response.json({balance:900}));
 await previous;
 assert.equal(display.balance,null);
 window.dispatchEvent(new Event('pagehide'));
 current.reply.resolve(Response.json({balance:800}));
 await next;
 assert.equal(current.signal.aborted,true);
 assert.equal(display.balance,null);
 const count=requests.length;
 await fixture.accountPosition();
 assert.equal(requests.length,count);
});
