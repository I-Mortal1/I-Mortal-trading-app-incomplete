import assert from 'node:assert/strict';
import test from 'node:test';

class Element extends EventTarget{
 children=[];
 textContent='';
 hidden=false;
 open=false;
 style={};
 setAttribute(){}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
 closest(){return receiveField;}
 showModal(){this.open=true;}
 close(){this.open=false;this.dispatchEvent(new Event('close'));}
 click(){this.dispatchEvent(new Event('click'));}
}
const receiveField=new Element(),body=new Element(),fields=new Map();
const $=id=>{
 if(!fields.has(id))fields.set(id,new Element());
 return fields.get(id);
};
globalThis.document={body,createElement:()=>new Element(),getElementById:$};
globalThis.window=Object.assign(new EventTarget(),{CustomEvent});
const redirects=[];
globalThis.location={search:'',replace:path=>redirects.push(path)};
const pending=[];
let listener;
globalThis.chrome=window.chrome={webview:{
 addEventListener(_type,callback){listener=callback;},
 postMessage(message){pending.push(message);}
}};
const address='0x'+'1'.repeat(40);
const network=$('transaction-network');
network.value='eth';
let action='send',historyOpens=0;
window.addEventListener('imortal-transactions-open',()=>historyOpens++);
const {bindWalletExecution}=await import('../account-authentication-host/wwwroot/wallet-execution-ui.js');
bindWalletExecution({getAction:()=>action,getSend:()=>({
 action:'send',network:'eth',token:{symbol:'ETH',network:'eth'},amount:'1',recipient:address,
}),getSwap:()=>assert.fail('wrong action')});
const [review]=body.children;
const [,summary,approve,,status]=review.children;
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function reply(method,result){
 const message=pending.shift();
 assert.equal(message?.method,method);
 listener({data:{channel:message.channel,id:message.id,ok:true,result}});
}
function reviewResult(){
 return {requestId:'review',summary:'Fixture review',requiresFreshBiometric:true,submitted:false,expiresAt:Date.now()+60000};
}

test('late native replies cannot reopen the review or publish an old transaction reference',async()=>{
 $('transaction-prepare').click();
 window.dispatchEvent(new Event('imortal-session-ended'));
 reply('chat-transaction-prepare',reviewResult());
 await tick();
 assert.equal(review.open,false);
 assert.equal(summary.textContent,'');
 assert.equal($('transaction-notice').textContent,'');

 $('transaction-prepare').click();
 reply('chat-transaction-prepare',reviewResult());
 await tick();
 assert.equal(review.open,true);
 approve.click();
 window.dispatchEvent(new Event('imortal-account-access-lost'));
 assert.equal(review.open,false);
 reply('chat-transaction-execute',{submitted:true,status:'pending',reference:'fixture-old-reference'});
 await tick();
 assert.equal(historyOpens,0);
 assert.equal(status.textContent,'Account context changed. Prepare a fresh review.');
 assert.equal(approve.disabled,true);
});

test('a late receive HTTP 401 cannot redirect a newer account context',async()=>{
 action='receive';
 const response=Promise.withResolvers();
 let signal;
 let losses=0;
 window.addEventListener('imortal-account-access-lost',()=>losses++);
 globalThis.fetch=async(path,options)=>{
  if(path==='/auth/web/csrf')return Response.json({token:'fixture'});
  assert.equal(path,'/auth/web/wallet');
  signal=options.signal;
  return response.promise;
 };
 window.dispatchEvent(new Event('imortal-transaction-open'));
 await tick();
 assert.ok(signal&&!signal.aborted);
 window.dispatchEvent(new Event('imortal-session-ended'));
 assert.equal(signal.aborted,true);
 response.resolve(new Response(null,{status:401}));
 await tick();
 assert.equal(losses,0);
 assert.deepEqual(redirects,[]);
 assert.match($('receive-address').children[1].textContent,/fresh account verification/);
});

test('a stale clipboard failure cannot update the cleared address',async()=>{
 globalThis.fetch=async path=>path==='/auth/web/csrf'?Response.json({token:'fixture'}):Response.json({
  deviceEnrollmentVerified:true,address,canReceive:true,network:'eth',
 });
 window.dispatchEvent(new Event('imortal-transaction-open'));
 await tick();
 const [,label,copy]=$('receive-address').children;
 assert.equal(label.textContent,address);
 const copied=Promise.withResolvers();
 Object.defineProperty(globalThis,'navigator',{configurable:true,value:{clipboard:{writeText:value=>{
  assert.equal(value,address);
  return copied.promise;
 }}}});
 copy.click();
 window.dispatchEvent(new Event('pagehide'));
 copied.reject(Error('clipboard unavailable'));
 await tick();
 assert.match(label.textContent,/fresh account verification/);
 assert.equal(copy.hidden,true);
});
