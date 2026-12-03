import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';

const root = new URL('../account-authentication-host/wwwroot/', import.meta.url);
const {window} = new JSDOM(await readFile(new URL('wallet.html', root), 'utf8'), {
 url: 'https://localhost/wallet.html?preview=1&demoWallet=base',
});
try {
 for (const key of ['window', 'document', 'location', 'Event', 'CustomEvent']) {
  globalThis[key] = key === 'window' ? window : window[key];
 }
 window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
 window.HTMLDialogElement.prototype.close = function () { this.open = false; };
 globalThis.fetch = async () => assert.fail('The Base simulation must use fixture prices');
 const observedAt = new Date().toISOString();
 const selection = {
  action: 'swap', network: 'base', exchangeId: 'uniswap', amount: '1',
  token: {symbol: 'ETH', network: 'base', priceUsd: 2000, observedAt},
  output: {symbol: 'USDC', network: 'base', address: '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', priceUsd: 1, observedAt},
 };
 const {bindWalletExecution} = await import(new URL('wallet-execution-ui.js', root));
 bindWalletExecution({getAction: () => 'swap', getSwap: () => selection, getSend: () => null});
 const byId = id => document.getElementById(id);
 byId('swap-prepare').click();
 await new Promise(setImmediate);
 const review = byId('wallet-execution-review');
 assert.equal(review.open, true);
 assert.equal(Number(byId('buy-amount').value), 2000);
 assert.match(byId('demo-swap-gas').textContent, /0\.0001 ETH/);
 assert.match(review.textContent, /indicative market estimate/);
 assert.match(review.textContent, /Modeled minimum received at 0\.5% slippage: 1990\.0 USDC/);
 assert.match(review.textContent, /same Demo Base wallet/);
 review.querySelector('.primary').click();
 assert.match(review.textContent, /Simulation complete/);
 assert.match(review.textContent, /0\.9999 ETH/);
 assert.match(review.textContent, /2500\.0 USDC/);
 console.log('Base wallet UI displayed fixture output and charged modeled gas to the simulated wallet.');
} finally {
 window.close();
}
