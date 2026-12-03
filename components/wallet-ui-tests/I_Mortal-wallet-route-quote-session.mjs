import assert from 'node:assert/strict';
import test from 'node:test';

class Element extends EventTarget{
 disabled=false;
 open=true;
 dataset={};
 value='—';
 textContent='';
 click(){if(!this.disabled)this.dispatchEvent(new Event('click'));}
}
const timers=new Map();
let sequence=0;
const win=Object.assign(new EventTarget(),{
 CustomEvent,
 setTimeout(callback){timers.set(++sequence,callback);return sequence;},
 clearTimeout(id){timers.delete(id);},
});
const elements=new Map();
const doc={defaultView:win,getElementById(id){
 if(!elements.has(id))elements.set(id,new Element());
 return elements.get(id);
}};
const $=id=>doc.getElementById(id);
const redirect=[],requests=[];
globalThis.window=win;
globalThis.location={search:'',replace:path=>redirect.push(path)};
globalThis.fetch=async(path,options)=>{
 if(path==='/auth/web/csrf')return Response.json({token:'fixture'});
 assert.equal(path,'/auth/web/wallet/quote');
 const reply=Promise.withResolvers();
 requests.push({reply,signal:options.signal,body:JSON.parse(options.body)});
 return reply.promise;
};
const {bindRouteQuote}=await import('../account-authentication-host/wwwroot/wallet-route-quote.mjs');
const {walletRequest}=await import('../account-authentication-host/wwwroot/wallet-api.mjs');
const address=digit=>'0x'+digit.repeat(40);
const selection={network:'base',exchangeId:'uniswap',amount:'1',
 token:{network:'base',source:'configured',address:address('2'),decimals:18},
 output:{network:'base',source:'configured',address:address('3'),decimals:6}};
const load=digit=>win.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail:{
 network:'base',address:address(digit),deviceEnrollmentVerified:true,canReceive:true,
}}));
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const replyQuote=(entry,amountOut)=>entry.reply.resolve(Response.json({...entry.body,
 amountIn:entry.body.amount,amountOut,routing:'CLASSIC',indicativeOnly:true,executionAuthorized:false}));
bindRouteQuote({doc,getSelection:()=>selection,request:walletRequest});

test('a replaced account can quote while the prior request is still settling',async()=>{
 load('1');
 const staleTimer=[...timers.values()][0];
 $('swap-provider-quote').click();
 await tick();
 const [old]=requests;
 assert.equal(old.body.swapper,address('1'));
 load('4');
 assert.equal(old.signal.aborted,true);
 staleTimer();
 assert.equal(requests.length,1);
 $('swap-provider-quote').click();
 await tick();
 const current=requests[1];
 assert.equal(current.body.swapper,address('4'));
 old.reply.resolve(new Response(null,{status:401}));
 await tick();
 assert.deepEqual(redirect,[]);
 assert.equal($('swap-provider-quote').disabled,true);
 assert.equal($('buy-amount').value,'—');
 replyQuote(current,'1234567');
 await tick();
 assert.equal($('buy-amount').value,'1.234567');
 assert.equal($('swap-provider-quote').disabled,false);
});

test('pagehide retires active requests and suppresses late estimates and timers',async()=>{
 $('swap-provider-quote').click();
 await tick();
 const entry=requests.at(-1),count=requests.length;
 win.dispatchEvent(new Event('pagehide'));
 assert.equal(entry.signal.aborted,true);
 replyQuote(entry,'9999999');
 await tick();
 assert.equal($('buy-amount').value,'—');
 assert.equal(timers.size,0);
 $('swap-provider-quote').click();
 assert.equal(requests.length,count);
});
