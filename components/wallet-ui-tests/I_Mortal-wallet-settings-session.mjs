import assert from 'node:assert/strict';
import test from 'node:test';

class Element extends EventTarget{
 children=[];
 open=false;
 hidden=false;
 textContent='';
 content={cloneNode:()=>new Element()};
 setAttribute(){}
 replaceChildren(...children){this.children=children;}
 append(...children){this.children.push(...children);}
 showModal(){this.open=true;}
 close(){this.open=false;this.dispatchEvent(new Event('close'));}
 click(){this.dispatchEvent(new Event('click'));}
}
const elements=new Map(),$=id=>{
 if(!elements.has(id))elements.set(id,new Element());
 return elements.get(id);
};
let settingsClick;
globalThis.document={getElementById:$,createElement:()=>new Element(),addEventListener(type,listener){
 if(type==='click')settingsClick=listener;
}};
const redirects=[],requests=[],names=[];
globalThis.window=Object.assign(new EventTarget(),{CustomEvent});
globalThis.location={search:'',replace:path=>redirects.push(path)};
globalThis.fetch=async(path,options)=>{
 if(path==='/auth/web/csrf')return Response.json({token:'fixture'});
 const reply=Promise.withResolvers();
 requests.push({path,body:JSON.parse(options.body),signal:options.signal,reply});
 return reply.promise;
};
window.addEventListener('imortal-account-name',event=>names.push(event.detail));
await import('../account-authentication-host/wwwroot/wallet-settings.js');
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function load(displayName,address=null){
 const detail={displayName,address};
 window.dispatchEvent(new CustomEvent('imortal-account-loaded',{detail}));
 return detail;
}

test('session replacement clears profile fields and withholds a late label-save result',async()=>{
 const previous=load('Previous account','0x'+'1'.repeat(40));
 $('open-settings').click();
 settingsClick({target:{closest:()=>({dataset:{setting:'label'}})}});
 $('account-label').value='Previous saved label';
 $('edit-label-form').dispatchEvent(new Event('submit',{cancelable:true}));
 await tick();
 const [old]=requests;
 assert.equal(old.path,'/auth/web/profile/label');
 assert.deepEqual(old.body,{displayName:'Previous saved label'});
 window.dispatchEvent(new Event('imortal-session-ended'));
 assert.equal(old.signal.aborted,true);
 assert.equal($('settings-dialog').open,false);
 assert.equal($('settings-detail-dialog').open,false);
 assert.deepEqual($('settings-detail-body').children,[]);
 load('Current account');
 old.reply.resolve(new Response(null,{status:204}));
 await tick();
 assert.equal($('settings-account-name').textContent,'Current account');
 assert.equal($('settings-wallet-address').textContent,'Address not provisioned');
 assert.equal(previous.displayName,'Previous account');
 assert.deepEqual(names,[]);
});

test('a late logout cannot redirect a newer session and duplicate clicks coalesce',async()=>{
 $('sign-out-settings').click();
 $('sign-out-settings').click();
 await tick();
 assert.equal(requests.length,2);
 const old=requests[1];
 assert.equal(old.path,'/auth/web/logout');
 window.dispatchEvent(new Event('pagehide'));
 assert.equal(old.signal.aborted,true);
 load('Restored account');
 $('sign-out-settings').click();
 await tick();
 const current=requests[2];
 assert.equal(current.path,'/auth/web/logout');
 old.reply.resolve(new Response(null,{status:204}));
 await tick();
 assert.deepEqual(redirects,[]);
 assert.equal($('settings-account-name').textContent,'Restored account');
 current.reply.resolve(new Response(null,{status:204}));
 await tick();
 assert.deepEqual(redirects,['/']);
 assert.equal($('settings-account-name').textContent,'Your account');
});
