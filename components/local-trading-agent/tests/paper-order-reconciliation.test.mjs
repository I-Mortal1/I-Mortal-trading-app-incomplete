import assert from 'node:assert/strict';
import {rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {LocalTradingAgent} from '../src/runtime.mjs';
import {TradingStore} from '../src/storage.mjs';
import {mkdtempSync} from './private-temp.mjs';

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
const orderId = '11111111-1111-4111-8111-111111111111';
const scope = [grant.accountId, grant.id, orderId];

async function fixture(run) {
 const root = mkdtempSync(join(tmpdir(), 'imortal-paper-reconcile-'));
 const approvedMetadata = new Map([[metadata.credentialRef, metadata]]);
 const authority = {verifyGrant: async () => true, verifyExchangePermissions: async () => true};
 let journal, runtime, connectionId;
 try {
  journal = new TradingStore(join(root, 'journal.db'));
  runtime = new LocalTradingAgent({
   authority,
   credentials: {inspect: async (_account, ref) => approvedMetadata.get(ref)}, journal, clock: () => 1000,
  });
  ({connectionId} = await runtime.connect(grant, caller));
  await runtime.limitOrder(connectionId, caller, {
   id: orderId, market: grant.market, side: 'buy', amount: '0.25', price: '2000',
  });
  const retire = async () => {
   await runtime.disconnect(connectionId, caller);
   connectionId = undefined;
  };
  const reconnect = async () => {
   if (connectionId) await retire();
   ({connectionId} = await runtime.connect(grant, caller));
   return connectionId;
  };
  await run({journal, runtime, connectionId, reconnect, retire, approvedMetadata, authority});
 } finally {
  try {
   if (connectionId) await runtime.disconnect(connectionId, caller);
  } finally {
   try { journal?.close(); } finally { rmSync(root, {recursive: true, force: true}); }
  }
 }
}

test('terminal paper fill is reconciled and cannot be canceled', () => fixture(async ({journal, runtime, connectionId}) => {
 const status = await runtime.orderStatus(connectionId, caller, orderId);
 assert.deepEqual(status, {
  id: orderId, symbol: grant.market, status: 'closed', filled: 0.25, remaining: 0,
  feeReconciliation: 'observed',
 });
 await assert.rejects(runtime.cancelOrder(connectionId, caller, orderId), /ORDER_CANCEL_NOT_SUPPORTED/);
 await assert.rejects(journal.reserveCancellation(...scope), /CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 assert.equal(journal.cancellationObservation(...scope), null);
}));

test('a conflicting terminal observation never leaves the runtime as success', () => fixture(async ({journal, runtime, connectionId}) => {
 journal.reconcile(...scope, 'canceled');
 await assert.rejects(runtime.orderStatus(connectionId, caller, orderId), /ORDER_RECONCILIATION_MISMATCH/);
 await assert.rejects(runtime.cancelOrder(connectionId, caller, orderId), /CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
 assert.equal(journal.reconcile(...scope, 'canceled').status, 'canceled');
 assert.equal(journal.cancellationObservation(...scope), null);
}));

test('a same-grant reconnect retains the fill and retires the old connection', () => fixture(async ({runtime, connectionId, reconnect}) => {
 const status = await runtime.orderStatus(connectionId, caller, orderId);
 const resumed = await reconnect();
 assert.notEqual(resumed, connectionId);
 assert.deepEqual(await runtime.orderStatus(resumed, caller, orderId), status);
 await assert.rejects(runtime.orderStatus(connectionId, caller, orderId), /UNKNOWN_AGENT_CONNECTION/);
 await assert.rejects(runtime.cancelOrder(resumed, caller, orderId), /ORDER_CANCEL_NOT_SUPPORTED/);
 assert.deepEqual(runtime.paperAccountSummary(grant), {virtualCashCents: '950000', trades: 1});
}));

test('paper order readback is isolated from other grants', () => fixture(async ({journal, runtime, connectionId}) => {
 const foreignGrant = {...grant, id: 'foreign-grant'};
 // A fixture-owned journal row exercises adapter isolation past journal membership.
 await journal.reserve({accountId: grant.accountId, grantId: foreignGrant.id,
                        intentId: orderId, notional: '1', maximum: '2'});
 await journal.record(foreignGrant.id, orderId, 'submitted', orderId);
 const {connectionId: foreign} = await runtime.connect(foreignGrant, caller);
 try {
  await assert.rejects(runtime.orderStatus(foreign, caller, orderId), /ORDER_RECONCILIATION_MISMATCH/);
  assert.equal((await runtime.orderStatus(connectionId, caller, orderId)).status, 'closed');
  assert.deepEqual(runtime.paperAccountSummary(foreignGrant), {virtualCashCents: '1000000', trades: 0});
 } finally {
  await runtime.disconnect(foreign, caller);
 }
}));

test('paper venue and network scopes stay independent even when fixtures reuse a grant ID', () => fixture(async ({runtime, connectionId, approvedMetadata}) => {
 for (const [field, value] of [['exchangeId', 'bitget'], ['network', 'Base']]) {
  const alternateMetadata = {...metadata, [field]: value, credentialRef: `fixture-${field}`};
  approvedMetadata.set(alternateMetadata.credentialRef, alternateMetadata);
  const alternateGrant = {...grant, ...alternateMetadata};
  const {connectionId: alternate} = await runtime.connect(alternateGrant, caller);
  try {
   // The existing journal row matches the grant ID, so the adapter must deny the fill itself.
   await assert.rejects(runtime.orderStatus(alternate, caller, orderId), /ORDER_RECONCILIATION_MISMATCH/);
   assert.deepEqual(runtime.paperAccountSummary(alternateGrant), {virtualCashCents: '1000000', trades: 0});
  } finally {
   await runtime.disconnect(alternate, caller);
  }
 }
 assert.equal((await runtime.orderStatus(connectionId, caller, orderId)).status, 'closed');
 assert.deepEqual(runtime.paperAccountSummary(grant), {virtualCashCents: '950000', trades: 1});
}));

test('invalid precision and insufficient paper holdings leave the intent and budget unused', () => fixture(async ({journal, runtime, connectionId}) => {
 const next = {id: '22222222-2222-4222-8222-222222222222', market: grant.market,
               side: 'sell', amount: '0.25', price: '2000'};
 const before = journal.intents(grant.accountId, grant.id);
 const summary = runtime.paperAccountSummary(grant);
 for (const change of [{amount: '0.250000001'}, {price: '2000.001'}, {amount: '0.5'}]) {
  await assert.rejects(runtime.limitOrder(connectionId, caller, {...next, ...change}), /UNAUTHORIZED_ORDER/);
  assert.deepEqual(journal.intents(grant.accountId, grant.id), before);
  assert.deepEqual(runtime.paperAccountSummary(grant), summary);
 }
 assert.deepEqual(await runtime.limitOrder(connectionId, caller, next), {status: 'submitted', order: {id: next.id}});
 assert.equal((await runtime.orderStatus(connectionId, caller, next.id)).status, 'closed');
 assert.deepEqual(runtime.paperAccountSummary(grant), {virtualCashCents: '1000000', trades: 2});
}));

for (const event of ['disconnect', 'revocation']) {
 test(`${event} during permission verification prevents a new journal reservation`, () => fixture(async ({journal, runtime, connectionId, authority, retire, reconnect}) => {
  const next = {id: '33333333-3333-4333-8333-333333333333', market: grant.market,
                side: 'sell', amount: '0.25', price: '2000'};
  const before = journal.intents(grant.accountId, grant.id);
  const summary = runtime.paperAccountSummary(grant);
  authority.verifyExchangePermissions = async () => {
   if (event === 'disconnect') await retire();
   else authority.verifyGrant = async () => false;
   return true;
  };
  await assert.rejects(runtime.limitOrder(connectionId, caller, next),
                        event === 'disconnect' ? /UNKNOWN_AGENT_CONNECTION/ : /TRADING_GRANT_REVOKED/);
  assert.deepEqual(journal.intents(grant.accountId, grant.id), before);
  assert.deepEqual(runtime.paperAccountSummary(grant), summary);
  authority.verifyGrant = async () => true;
  authority.verifyExchangePermissions = async () => true;
  const resumed = await reconnect();
  assert.equal((await runtime.limitOrder(resumed, caller, next)).order.id, next.id);
 }));

 test(`${event} after a durable fill withholds success and preserves the submitted order`, () => fixture(async ({journal, runtime, connectionId, authority, retire, reconnect}) => {
  const next = {id: '44444444-4444-4444-8444-444444444444', market: grant.market,
                side: 'buy', amount: '0.25', price: '2000'};
  const record = journal.record.bind(journal);
  const outcomes = [];
  journal.record = async (...args) => {
   await record(...args);
   outcomes.push(args[2]);
   if (event === 'disconnect') await retire();
   else authority.verifyGrant = async () => false;
  };
  await assert.rejects(runtime.limitOrder(connectionId, caller, next),
                       /ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
  assert.deepEqual(outcomes, ['submitted']);
  const submitted = journal.intents(grant.accountId, grant.id).find(row => row.intentId === next.id);
  assert.deepEqual({...submitted}, {
   intentId: next.id, amount: '500000000000000000000', status: 'submitted', providerId: next.id,
  });
  journal.record = record;
  authority.verifyGrant = async () => true;
  const resumed = await reconnect();
  assert.equal((await runtime.orderStatus(resumed, caller, next.id)).status, 'closed');
  await assert.rejects(runtime.limitOrder(resumed, caller, next), /ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED/);
  assert.deepEqual(runtime.paperAccountSummary(grant), {virtualCashCents: '900000', trades: 2});
 }));
}
