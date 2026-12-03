import assert from 'node:assert/strict';import {readFile} from 'node:fs/promises';import {JSDOM} from 'jsdom';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url),nativeTest=process.env.IMORTAL_TEST_NATIVE==='1';
const dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://wallet.example/wallet.html'+(nativeTest?'':'?preview=1'),runScripts:'outside-only'}),w=dom.window;
for(const key of ['window','document','location','Event','CustomEvent'])globalThis[key]=key==='window'?w:w[key];
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};w.HTMLDialogElement.prototype.close=function(){this.open=false;this.dispatchEvent(new w.Event('close'));};
const $=id=>document.getElementById(id),tick=()=>new Promise(r=>setTimeout(r,0)),settle=async()=>{await tick();await tick();await tick();};const requests=[];
let checkout=null,lost=false,quoteLifetime=300000;const exactAmount='12345.670000000000000001';
if(nativeTest){let listener;w.chrome={webview:{addEventListener:(_,callback)=>listener=callback,postMessage:request=>{
 requests.push(request);let result,ok=true,error;
 if(request.method==='bankr-club-status')result={hasMembership:false,autoRenew:false};
 else if(request.method==='bankr-club-quote')result={amount:exactAmount,usdPrice:20,plan:request.payload.plan,quotedAt:Date.now(),expiresAt:Date.now()+quoteLifetime};
 else if(request.method==='bankr-club-checkout-prepare'){checkout={checkoutId:'11111111-1111-4111-8111-111111111111',status:'prepared',plan:request.payload.plan,amount:exactAmount,bankrWallet:'0x'+'2'.repeat(40),fundingSummary:'Send exactly the approved BNKR; maximum fee reviewed natively.'};result=checkout;}
 else if(request.method==='bankr-club-checkout-fund'){checkout={...checkout,status:'funding-pending',fundingReference:'0x'+'a'.repeat(64)};result=checkout;}
 else if(request.method==='bankr-club-checkout-status'){if(checkout?.status==='funding-pending')checkout={...checkout,status:'funded'};result={checkout};}
 else if(request.method==='bankr-club-checkout-review')result={checkoutId:checkout.checkoutId,reviewId:'22222222-2222-4222-8222-222222222222',summary:'Approve BNKR membership; subscription auto-renews. Credits are separate.',expiresAt:Date.now()+60000,quote:{amount:exactAmount,usdPrice:20,plan:checkout.plan,quotedAt:Date.now(),expiresAt:Date.now()+300000}};
 else if(request.method==='bankr-club-checkout-pay'){checkout={...checkout,status:lost?'uncertain':'confirmed'};result=checkout;if(lost){ok=false;error='BANKR_CLUB_PAYMENT_UNCERTAIN';}}
 else throw Error('Unexpected native action '+request.method);
 queueMicrotask(()=>listener({data:{channel:request.channel,id:request.id,ok,result,error}}));
 }}};}
await import(new URL('bankr-club.js',root));
assert.equal($('bankr-create-account').nextElementSibling.id,'bankr-club-open');assert.equal($('bankr-club-open').textContent,'BNKR club');
$('bankr-club-open').click();await settle();assert.equal($('bankr-club-dialog').open,true);assert.equal($('bankr-club-quote').disabled,!nativeTest);assert.equal($('bankr-club-prepare').disabled,!nativeTest);
assert.match($('bankr-club-dialog').textContent,/Fund & subscribe inside I-Mortal/);assert.match($('bankr-club-dialog').textContent,/credits are separate/);assert.match($('bankr-club-dialog').textContent,/BNKR is held in Bankr/);
assert.ok([...$('bankr-membership-panel').querySelectorAll('input')].every(el=>el.type==='checkbox'));
if(nativeTest){
 assert.ok(requests.every(r=>!['bankr-club-checkout-fund','bankr-club-checkout-pay'].includes(r.method)));
 assert.equal(requests.filter(r=>r.method==='bankr-club-quote').length,1);assert.ok($('bankr-club-quote-value').textContent.includes(exactAmount));assert.match($('bankr-club-quote-countdown').textContent,/expires in/);
 $('bankr-club-plan').value='yearly';$('bankr-club-plan').dispatchEvent(new w.Event('change'));await settle();assert.equal(requests.filter(r=>r.method==='bankr-club-quote').length,2);assert.match($('bankr-club-quote-value').textContent,/yearly/);$('bankr-club-quote').click();await settle();assert.ok($('bankr-club-quote-value').textContent.includes(exactAmount+' BNKR'));assert.equal(requests.at(-1).payload.plan,'yearly');
 quoteLifetime=50;$('bankr-club-quote').click();await settle();await new Promise(r=>setTimeout(r,1100));assert.match($('bankr-club-quote-value').textContent,/Quote expired/);assert.ok(!$('bankr-club-quote-value').textContent.includes(exactAmount));quoteLifetime=300000;
 $('bankr-club-prepare').click();await settle();assert.equal($('bankr-club-fund').hidden,false);assert.equal($('bankr-club-plan').disabled,true);
 const before=requests.length;$('bankr-club-fund').click();await settle();assert.equal(requests.length,before);assert.match($('bankr-club-status').textContent,/accept/);
 $('bankr-club-payment-consent').checked=true;$('bankr-club-fund').click();await settle();assert.equal($('bankr-club-check').hidden,false);assert.equal($('bankr-club-pay').hidden,true);
 $('bankr-club-check').click();await settle();assert.equal($('bankr-club-review').hidden,false);
 $('bankr-club-review').click();await settle();assert.equal($('bankr-club-pay').hidden,false);assert.match($('bankr-club-purchase-summary').textContent,/auto-renews/);
 $('bankr-club-pay').click();await settle();assert.equal(requests.at(-1).payload.consent,true);assert.match($('bankr-club-status').textContent,/confirmed/);
 assert.equal(requests.filter(r=>r.method==='bankr-club-checkout-fund').length,1);assert.equal(requests.filter(r=>r.method==='bankr-club-checkout-pay').length,1);
 $('bankr-club-close').click();checkout={...checkout,status:'funded'};lost=true;$('bankr-club-open').click();await settle();$('bankr-club-review').click();await settle();$('bankr-club-payment-consent').checked=true;$('bankr-club-pay').click();await settle();
 assert.match($('bankr-club-status').textContent,/uncertain/);assert.equal($('bankr-club-prepare').disabled,true);assert.equal($('bankr-club-fund').hidden,true);assert.equal($('bankr-club-pay').hidden,true);
 w.dispatchEvent(new w.CustomEvent('imortal-account-loaded'));assert.equal($('bankr-club-dialog').open,false);assert.equal($('bankr-club-membership').textContent,'Not checked');assert.equal($('bankr-club-checkout-details').textContent,'');
}else assert.equal(requests.length,0);
$('bankr-club-close').click();w.close();console.log('Passed BNKR Club UI: explicit staged checkout, biometric actions, native-only activation, consent, uncertain-outcome blocking and account reset.');
