import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const html=await readFile(new URL('index.html',root),'utf8');
const code=(await readFile(new URL('auth.js',root),'utf8')).replace(/^import .*;$/gm,'');
for(const response of [null,{}, {accountId:'user',expiresAt:'invalid'}, {accountId:'user',expiresAt:new Date(0).toISOString()}, {accountId:'',expiresAt:new Date(Date.now()+60000).toISOString()}]) {
 const dom=new JSDOM(html,{url:'https://wallet.invalid/',runScripts:'outside-only'}),w=dom.window;
 const control=w.document.getElementById('finish-registration');control.disabled=true;
 w.fetch=async path=>({ok:true,status:200,json:async()=>path==='/auth/web/csrf'?{token:'test-csrf'}:path==='/ui-assets.json'?{}:response});
 delete w.BroadcastChannel;w.setInterval=()=>0;
 await w.eval(`(async()=>{const tradeFeePolicy={};const registrationRiskPolicy={sections:[]};${code}\n})()`);
 assert.equal(w.document.getElementById('login-view').hidden,false,'invalid session must not open account');
 assert.equal(control.disabled,true,'busy completion must preserve disabled controls');
 w.document.getElementById('verification-code').value='12345678';
 w.dispatchEvent(new w.Event('pagehide'));
 assert.equal(w.document.getElementById('verification-code').value,'');
 assert(!w.document.getElementById('notice').textContent.includes('user'));
 w.close();
}
console.log('Passed account access boundary checks: malformed/expired sessions rejected, disabled controls preserved, verification code cleared on page exit.');
