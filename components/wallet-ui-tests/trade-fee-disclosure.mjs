import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';
const html=await readFile(new URL('../account-authentication-host/wwwroot/wallet.html',import.meta.url),'utf8'),dom=new JSDOM(html),template=dom.window.document.getElementById('setting-disclosures');
assert(template);const text=template.content.textContent;
for(const phrase of ['ordinary DEX I-Mortal agent trades','CEX trades have no fixed I-Mortal fee or wallet fee reserve','exchange-paid broker rebates','No additional user markup','Manual Swap, Buy, Sell, Receive and Send actions','exempt from this platform fee','not active','0.05 USDC','registration','including collection gas','once per completed order','No additional gas charge','collection is deferred','Automatic collection is not connected','publicly expose their destination'])assert(text.includes(phrase),phrase);
assert.equal(template.content.querySelectorAll('button,input,a').length,0);
dom.window.close();console.log('Passed fee disclosure: inclusive cap, no extra gas debit, once-per-trade terms and inactive status.');
