import assert from 'node:assert/strict';
import test from 'node:test';
import {TradingConnectionService} from '../src/service.mjs';
import {LocalTradingAgent} from '../src/runtime.mjs';
import {createNativeTradingHandler} from '../src/native-bridge.mjs';
import {TeeTradingAdapter} from '../src/tee-trading-adapter.mjs';
import {EnrollmentPermissionVerifier, createProtectedCexEnrollmentGateway} from '../src/enrollment-permission-verifier.mjs';
import {ProtectedCexBindingCommit} from '../src/cex-binding-record.mjs';
import {verifyProtectedEnrollmentPermissions} from '../src/protected-enrollment.mjs';
import {EvmDexAdapter, HyperliquidAdapter, SolanaDexAdapter} from '../src/dex.mjs';
import {CexAdapter, RobinhoodAdapter} from '../src/cex.mjs';
import {PublicCexMarketData} from '../src/public-cex-market.mjs';
import {OfficialCliMarketData} from '../src/official-cli-market.mjs';
import {KrakenCliPaperConnector} from '../src/kraken-cli-paper.mjs';
import {resolve} from 'node:path';
import catalog from '../../account-authentication-host/wwwroot/exchange-catalog.json' with {type:'json'};

const service = TradingConnectionService.prototype;
const denied = {message: 'TEE_PROTECTED_EGRESS_REQUIRED'};

test('paper runtime fills an order without invoking an injected exchange factory', async () => {
 const caller = {accountId: 'acct', agentId: 'agent', ownerDeviceId: 'device', sessionId: 'session'};
 const metadata = {
  accountId: caller.accountId, ownerDeviceId: caller.ownerDeviceId, exchangeId: 'kraken',
  network: 'Exchange account', credentialRef: 'fixture', bindingHash: 'a'.repeat(64),
 };
 const grant = {
  ...metadata, agentId: caller.agentId, id: 'paper-grant', version: 3, mode: 'paper',
  kind: 'limit-order', market: 'ETH/USD', expiresAt: 61_000,
  maxAmount: '2', maxNotional: '3000', maxTotalNotional: '3000',
  delegatedSigner: {keyAddress: '0x' + '1'.repeat(40)},
 };
 const records = [];
 const runtime = new LocalTradingAgent({
  authority: {verifyGrant: async () => true, verifyExchangePermissions: async () => true},
  credentials: {inspect: async () => metadata},
  journal: {reserve: async () => {}, record: async (...args) => { records.push(args); }},
  factory: () => assert.fail('Injected exchange factory must not run'),
  clock: () => 1000,
 });
 const {connectionId} = await runtime.connect(grant, caller);
 try {
  const id = '11111111-1111-4111-8111-111111111111';
  const result = await runtime.limitOrder(connectionId, caller, {
   id, market: 'ETH/USD', side: 'buy', amount: '1', price: '2000',
  });
  assert.deepEqual(result, {status: 'submitted', order: {id}});
  assert.deepEqual(runtime.paperAccountSummary(grant), {virtualCashCents: '800000', trades: 1});
  assert.deepEqual(records, [[grant.id, id, 'submitted', id]]);
 } finally {
  await runtime.disconnect(connectionId, caller);
 }
 const {connectionId: resumed} = await runtime.connect(grant, caller);
 try {
  assert.deepEqual(runtime.paperAccountSummary(grant), {virtualCashCents: '800000', trades: 1});
  for (const key of ['accountId', 'agentId', 'ownerDeviceId', 'id']) {
   assert.deepEqual(runtime.paperAccountSummary({...grant, [key]: 'other-fixture'}), {
    virtualCashCents: '1000000', trades: 0,
   });
  }
 } finally {
  await runtime.disconnect(resumed, caller);
 }
});

test('standalone runtime denies live grants before looking up a caller or adapter', async () => {
 const caller = new Proxy({}, {get: () => assert.fail('Caller must not be read')});
 const receiver = Object.freeze({});
 await assert.rejects(LocalTradingAgent.prototype.connect.call(receiver, {mode: 'live'}, caller), denied);
 await assert.rejects(LocalTradingAgent.prototype.connect.call(receiver, {}, caller), denied);
});

test('native bridge denies provider-backed requests before calling host or service', async () => {
 let callbacks = 0;
 const unexpected = async () => { callbacks++; throw Error('Unexpected provider callback'); };
 const origin = 'https://wallet.example';
 const handle = createNativeTradingHandler({
  allowedOrigin: origin,
  nativeHost: {requestTradingAuthorization: unexpected},
  service: {paperQuote: unexpected, reconnect: unexpected, connect: unexpected},
 });
 const id = '11111111-1111-4111-8111-111111111111';
 const connection = {exchangeId: 'kraken', network: 'Exchange account', mode: 'live'};
 for (const [method, payload] of [
  ['paper-quote', {exchangeId: 'kraken', market: 'ETH/USD'}],
  ['onboard', connection],
  ['connect', connection],
 ]) {
  const reply = await handle({sourceOrigin: origin, session: 'fixture', message: {
   channel: 'imortal.trading.v1', id, method, payload,
  }});
  assert.equal(reply.ok, false);
  assert.equal(reply.error, denied.message);
 }
 assert.equal(callbacks, 0);
});

test('enrollment permission verification denies before accessing the resolver or gateway', async () => {
 const unexpected = () => assert.fail('Enrollment callbacks must not run');
 const verifier = new EnrollmentPermissionVerifier({
  gateway: {verifyBinding: unexpected, verifyCurrentChannel: unexpected, executeTradingOperation: unexpected},
  resolveEnrollment: unexpected,
  recordPermissionEvidence: unexpected,
  authenticateCurrentCaller: unexpected,
  clock: unexpected,
 });
 await assert.rejects(verifier.verifyEnrollmentPermissions({}), denied);
 const bindingCommit = new ProtectedCexBindingCommit({
  lookupPermissionEvidence: unexpected, authorizeBinding: unexpected,
  consumeAndStoreBinding: unexpected, clock: unexpected,
 });
 const gateway = createProtectedCexEnrollmentGateway({verifier, bindingCommit});
 assert.deepEqual(Object.keys(gateway), ['verifyEnrollmentPermissions', 'commitCexBinding']);
 assert.equal(Object.isFrozen(gateway), true);
 await assert.rejects(gateway.verifyEnrollmentPermissions({}), denied);
 await assert.rejects(gateway.commitCexBinding({}), denied);
 const options = new Proxy({}, {get: unexpected});
 await assert.rejects(verifyProtectedEnrollmentPermissions(options), denied);
});

test('the TEE trading adapter denies before reading an injected gateway', () => {
 let reads = 0;
 const options = new Proxy({}, {get() { reads++; throw Error('Unexpected gateway read'); }});
 assert.throws(() => new TeeTradingAdapter(options), denied);
 assert.equal(reads, 0);
});

test('public CEX market adapters deny before using the SDK or CLI', async () => {
 const market = new PublicCexMarketData({factory: () => assert.fail('SDK factory must not run')});
 await assert.rejects(market.ticker('kraken', 'ETH/USD'), denied);
 await assert.rejects(OfficialCliMarketData.prototype.ticker.call(Object.freeze({}), null, 'binance', 'ETH/USD'), denied);
});

test('Kraken paper CLI operations deny before authorizing or running a command', async () => {
 const unexpected = () => assert.fail('The paper connector must deny before callbacks');
 const connector = new KrakenCliPaperConnector({
  binaryPath: resolve('unused-kraken-fixture'),
  binarySha256: '0'.repeat(64),
  stateRoot: resolve('unused-paper-state'),
  authorizeSession: unexpected,
  run: unexpected,
  verifyWindowsPrivateDirectory: unexpected,
 });
 for (const operation of ['open', 'status', 'history', 'balance', 'orders']) {
  await assert.rejects(connector[operation](null), denied);
 }
 await assert.rejects(connector.order(null, {market: 'ETH/USD', side: 'buy', quantity: '1', price: '2000'}), denied);
});

test('DEX constructors deny before reading drivers or RPC configuration', () => {
 let reads = 0;
 const input = new Proxy({}, {get() { reads++; throw Error('Unexpected input read'); }});
 assert.throws(() => new EvmDexAdapter('uniswap', input, input, input), denied);
 assert.throws(() => new SolanaDexAdapter('jupiter', input, input, input), denied);
 assert.throws(() => new HyperliquidAdapter(input), denied);
 assert.equal(reads, 0);
});

for (const method of ['limitOrder', 'swap', 'orderStatus', 'cancelOrder']) {
 test(`A previously issued connection cannot use ${method} without accepted egress`, async () => {
  await assert.rejects(service[method].call(Object.freeze({}), null, 'fixture', null), denied);
 });
}

test('CEX constructors deny before reading credentials or creating a provider client', () => {
 let reads = 0;
 const input = new Proxy({}, {get() { reads++; throw Error('Unexpected credential read'); }});
 const factory = () => assert.fail('Provider factory must not run');
 const error = {message: 'TEE_PROTECTED_EXECUTION_REQUIRED'};
 for (const exchange of ['binance', 'coinbase', 'bybit', 'bitget', 'kraken', 'lbank', 'okx', 'kucoin']) {
  assert.throws(() => new CexAdapter(exchange, input, factory), error);
 }
 assert.throws(() => new RobinhoodAdapter(input, input), error);
 assert.equal(reads, 0);
});

test('provider-backed paper pricing and credential enrollment deny before host access', async () => {
 const receiver = Object.freeze({});
 await assert.rejects(service.paperQuote.call(receiver, null, {exchangeId: 'kraken'}), denied);
 await assert.rejects(service.registerBinding.call(receiver, null, {exchangeId: 'kraken'}), denied);
 let reads = 0;
 const active = new Proxy({}, {get() { reads++; throw Error('unexpected enrollment input read'); }});
 await assert.rejects(service.registerBinding.call(receiver, null, active), denied);
 await assert.rejects(service.registerBinding.call(receiver, null, null), denied);
 assert.equal(reads, 0);
});

const cexRoutes = catalog.providers.filter(provider => provider.category === 'cex')
 .flatMap(provider => provider.networks.map(network => [provider.id, network]));
assert.ok(cexRoutes.length > 0);
for (const [exchangeId, network] of [['uniswap', 'Base'], ...cexRoutes]) {
 test(`${exchangeId} live binding, connect, and reconnect deny before service access`, async () => {
  const receiver = Object.freeze({});
  const selection = {exchangeId, network, mode: 'live'};
  const delegatedSigner = {
   provider: 'fixture', agentId: 'fixture', keyAddress: 'fixture', keyRef: 'fixture',
  };
  await assert.rejects(service.registerDelegationBinding.call(receiver, null, {
   ...selection, delegatedSigner,
  }), denied);
  await assert.rejects(service.connect.call(receiver, null, selection), denied);
  await assert.rejects(service.reconnect.call(receiver, null, {exchangeId, network}), denied);
  if (exchangeId !== 'uniswap') {
   await assert.rejects(service.registerBinding.call(receiver, null, {exchangeId, network}), denied);
  }
 });
}
