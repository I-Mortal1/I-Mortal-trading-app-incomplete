import assert from 'node:assert/strict';
import test from 'node:test';

class Element extends EventTarget{
 dataset={};
 textContent='';
 attributes=new Map();
 setAttribute(name,value){this.attributes.set(name,value);}
}
const elements=new Map(),$=id=>{
 if(!elements.has(id))elements.set(id,new Element());
 return elements.get(id);
};
const channels=[],redirects=[],requests=[];
class Channel extends EventTarget{
 closed=false;
 constructor(name){super();assert.equal(name,'imortal-account');channels.push(this);}
 close(){this.closed=true;}
 signOut(){this.dispatchEvent(new MessageEvent('message',{data:'signed-out'}));}
}
globalThis.window=Object.assign(new EventTarget(),{BroadcastChannel:Channel,CustomEvent});
globalThis.document=Object.assign(new EventTarget(),{hidden:false,getElementById:$,
 querySelector:selector=>$(selector),querySelectorAll:()=>[]});
globalThis.location={search:'',replace:path=>redirects.push(path)};
globalThis.fetch=async(path,options)=>{
 if(path==='/auth/web/csrf')return Response.json({token:'fixture'});
 assert.equal(path,'/auth/web/performance');
 const reply=Promise.withResolvers();
 requests.push({reply,signal:options.signal});
 return reply.promise;
};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function respond(request,name){
 const at=Math.floor(Date.now()/1000);
 request.reply.resolve(Response.json({displayName:name,message:'Verified USD accounting.',
  history:[{at:at-60,valueUsd:100},{at,valueUsd:120}],periodPnlUsd:20,periodReturnPercent:20}));
}
await import('../account-authentication-host/wwwroot/performance.js');

test('session loss clears visible owner and chart and aborts outstanding reads',async()=>{
 await tick();
 respond(requests[0],'Prior account');
 await tick();
 assert.equal($('performance-owner').textContent,'Prior account');
 assert.notEqual($('performance-line').attributes.get('d'),'');
 document.dispatchEvent(new Event('visibilitychange'));
 await tick();
 const old=requests[1];
 window.dispatchEvent(new Event('imortal-session-ended'));
 assert.equal(old.signal.aborted,true);
 old.reply.resolve(new Response(null,{status:401}));
 await tick();
 assert.equal($('performance-owner').textContent,'Your account');
 assert.equal($('performance-line').attributes.get('d'),'');
 assert.deepEqual(redirects,[]);
 document.dispatchEvent(new Event('visibilitychange'));
 await tick();
 assert.equal(requests.length,2);
});

test('a restored page resubscribes to sign-out and ignores its retired channel',async()=>{
 window.dispatchEvent(new Event('pagehide'));
 assert.equal(channels[0].closed,true);
 window.dispatchEvent(Object.assign(new Event('pageshow'),{persisted:true}));
 await tick();
 assert.equal(channels.length,2);
 channels[0].signOut();
 assert.deepEqual(redirects,[]);
 respond(requests[2],'Current account');
 await tick();
 assert.equal($('performance-owner').textContent,'Current account');
 channels[1].signOut();
 assert.equal($('performance-owner').textContent,'Your account');
 assert.equal($('performance-line').attributes.get('d'),'');
 assert.deepEqual(redirects,['/#login']);
 window.dispatchEvent(new Event('pagehide'));
 assert.equal(channels[1].closed,true);
});
