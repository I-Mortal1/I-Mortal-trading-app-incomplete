import assert from 'node:assert/strict';
import {JSDOM} from 'jsdom';
import {readFile} from 'node:fs/promises';
const root=new URL('../account-authentication-host/wwwroot/',import.meta.url);
const dom=new JSDOM(await readFile(new URL('wallet.html',root),'utf8'),{url:'https://localhost:7443/wallet.html?preview=1'}),w=dom.window;
for(const key of ['window','document','Event','CustomEvent','MutationObserver'])globalThis[key]=key==='window'?w:w[key];
await import(new URL('wallet-dropdowns.js',root));
const select=document.getElementById('transaction-asset'),host=select.closest('.wallet-dropdown'),trigger=host.querySelector('.wallet-dropdown-trigger'),list=host.querySelector('[role=listbox]'),tick=()=>new Promise(resolve=>setTimeout(resolve,0));
assert.ok(select.hidden);assert.equal(trigger.textContent,'ETH');
for(const field of document.querySelectorAll('body.wallet-redesign select:not([data-search-only])'))assert.ok(field.closest('.wallet-dropdown'),'all initial dropdowns enhanced: '+field.id);
const panel=document.getElementById('settings-detail-body');panel.append(document.getElementById('setting-currency').content.cloneNode(true));await tick();
const currency=document.getElementById('local-currency');assert.ok(currency.closest('.wallet-dropdown'),'cloned settings dropdown enhanced');
const previousHost=currency.closest('.wallet-dropdown');panel.replaceChildren();await tick();
panel.append(document.getElementById('setting-language').content.cloneNode(true));await tick();
assert.ok(document.getElementById('wallet-language').closest('.wallet-dropdown'),'replacement settings dropdown enhanced');assert.equal(previousHost.isConnected,false);
const source=document.getElementById('market-source');assert.equal(source.tagName,'INPUT');assert.equal(source.type,'hidden');assert.equal(source.value,'all');assert.equal(source.closest('.wallet-dropdown'),null,'removed source selector must not be recreated');

for(const button of document.querySelectorAll('[data-token-picker]')){assert.ok(button.closest('.asset-picker-field'));assert.equal(button.textContent,'');assert.ok(button.querySelector('svg'));assert.ok(button.getAttribute('aria-label'));}
assert.equal(document.querySelectorAll('.asset-picker-field').length,4);
for(const id of ['sell-token','buy-token']){const field=document.getElementById(id);assert.ok(field.hidden);assert.equal(field.closest('.wallet-dropdown'),null);assert.ok(field.closest('.swap-asset-picker').querySelector('[data-token-picker] svg'));}

assert.equal(document.getElementById('swap-network').closest('.asset-picker-field'),null);
let changes=0;select.addEventListener('change',()=>changes++);
trigger.click();assert.equal(list.hidden,false);list.querySelector('[data-option-index="1"]').click();assert.equal(select.value,'USDC');assert.equal(trigger.textContent,'USDC');assert.equal(changes,1);assert.ok(list.hidden);
const option=document.createElement('option');option.value='NEW';option.textContent='New market token';select.append(option);await tick();trigger.click();assert.match(list.textContent,/New market token/);
host.dispatchEvent(new w.KeyboardEvent('keydown',{key:'End',bubbles:true}));assert.equal(document.activeElement.textContent,'New market token');document.activeElement.click();assert.equal(select.value,'NEW');
trigger.click();const escape=new w.KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true});host.dispatchEvent(escape);assert.ok(list.hidden);assert.equal(document.activeElement,trigger);
select.form.reset();await tick();assert.equal(trigger.textContent,'ETH');
const disabledNetwork=new w.Option('Unavailable fixture network','unavailable-fixture');disabledNetwork.disabled=true;document.getElementById('swap-network').append(disabledNetwork);await tick();
trigger.click();const other=document.getElementById('swap-network').closest('.wallet-dropdown').querySelector('button');other.click();assert.ok(list.hidden);assert.equal(other.getAttribute('aria-expanded'),'true');assert.ok(other.parentElement.querySelector('button[role=option]:disabled'));
select.disabled=true;await tick();assert.ok(trigger.disabled);
w.close();console.log('Passed asset dropdown checks: embedded icon pickers, native values/events, dynamic options, keyboard, reset, disabled options and menu dismissal.');
