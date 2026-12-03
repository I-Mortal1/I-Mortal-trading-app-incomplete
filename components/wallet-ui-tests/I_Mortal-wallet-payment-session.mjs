import assert from 'node:assert/strict';
import test from 'node:test';

class Element extends EventTarget{
 open=false;
 hidden=false;
 textContent='';
 getContext(){return {fillRect(){}};}
 showModal(){this.open=true;}
 click(){this.dispatchEvent(new Event('click'));}
}
const elements=new Map(),$=id=>{
 if(!elements.has(id))elements.set(id,new Element());
 return elements.get(id);
};
globalThis.document=Object.assign(new EventTarget(),{getElementById:$,createElement:()=>new Element()});
globalThis.window=Object.assign(new EventTarget(),{CustomEvent,isSecureContext:true,
 qrcode:()=>({addData(){},make(){},getModuleCount:()=>1,isDark:()=>false})});
const redirects=[],requests=[];
globalThis.location={search:'',replace:path=>redirects.push(path)};
globalThis.fetch=async(path,options)=>{
 if(path==='/auth/web/csrf')return Response.json({token:'fixture'});
 assert.equal(path,'/auth/web/wallet');
 const reply=Promise.withResolvers();
 requests.push({reply,signal:options.signal});
 return reply.promise;
};
await import('../account-authentication-host/wwwroot/wallet-payments.js');
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const address='0x'+'1'.repeat(40);

test('a late payment-wallet response cannot expose a QR or redirect the newer session',async()=>{
 $('open-payments').click();
 $('payment-generate').click();
 await tick();
 const [old]=requests;
 window.dispatchEvent(new Event('imortal-session-ended'));
 assert.equal(old.signal.aborted,true);
 old.reply.resolve(new Response(null,{status:401}));
 await tick();
 assert.deepEqual(redirects,[]);
 assert.equal($('payment-qr').hidden,true);

 $('payment-generate').click();
 await tick();
 requests.at(-1).reply.resolve(Response.json({
  deviceEnrollmentVerified:true,canTransact:true,network:'base',address,
 }));
 await tick();
 assert.equal($('payment-qr').hidden,false);
 assert.match($('payment-status').textContent,new RegExp(address));
 window.dispatchEvent(new Event('imortal-account-loaded'));
 assert.equal($('payment-qr').hidden,true);
 assert.equal($('payment-qr').width,0);
 assert.equal($('payment-qr').height,0);
 assert.ok(!$('payment-status').textContent.includes(address));
});

test('account loss clears scanned details and stops a late camera permission result',async()=>{
 const pendingCamera=Promise.withResolvers();
 let stops=0;
 Object.defineProperty(globalThis,'navigator',{configurable:true,value:{mediaDevices:{
  getUserMedia:()=>pendingCamera.promise,
 }}});
 $('payment-camera-start').click();
 window.dispatchEvent(new Event('imortal-account-access-lost'));
 pendingCamera.resolve({getTracks:()=>[{stop(){stops++;}}]});
 await tick();
 assert.equal(stops,1);
 assert.equal($('payment-camera').srcObject,null);

 const payload={protocol:'I-MORTAL/PAYMENT',version:1,network:'base',recipient:address,
  amount:'1',requestId:'b'.repeat(32),expiresAt:Date.now()+60000};
 window.dispatchEvent(new CustomEvent('imortal-payment-scan',{detail:JSON.stringify(payload)}));
 assert.equal($('payment-review').hidden,false);
 assert.equal($('payment-recipient').textContent,address);
 window.dispatchEvent(new Event('pagehide'));
 assert.equal($('payment-review').hidden,true);
 for(const field of ['payment-recipient','payment-value','payment-chain'])assert.equal($(field).textContent,'');
});
