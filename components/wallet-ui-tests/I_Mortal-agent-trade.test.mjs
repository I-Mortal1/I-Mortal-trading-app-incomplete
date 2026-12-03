import {allowsTradingResult} from '../account-authentication-host/wwwroot/trading-result-policy.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import {describeAgentStop, stopAgentConnections} from '../account-authentication-host/wwwroot/agent-trade-stop.mjs';
import {validAgentTradePerformance} from '../account-authentication-host/wwwroot/agent-trade-performance.mjs';
import {projectAgentTradePerformance} from '../local-trading-agent/src/agent-trade-performance.mjs';
import {digest} from '../local-trading-agent/src/I_Mortal-public-canonical.mjs';
import {confirmsAgentGrantRetirement} from '../local-trading-agent/src/agent-stop-receipt.mjs';

test('stop acknowledgement cannot be replayed across requests, sessions or grants', () => {
 const command = {protocol:'imortal-agent-stop-v1',requestId:'r',sessionId:'s',grantId:'g'};
 const receipt = {protocol:'imortal-agent-stop-result-v1',commandDigest:digest(command),exchangeDisconnected:true};
 assert.equal(confirmsAgentGrantRetirement(command,receipt),true);
 for(const field of ['requestId','sessionId','grantId'])
  assert.equal(confirmsAgentGrantRetirement({...command,[field]:'different'},receipt),false);
 assert.equal(confirmsAgentGrantRetirement(command,true),false);
 assert.equal(confirmsAgentGrantRetirement(command,{...receipt,credential:'fixture'}),false);
});

test('manual stop sends one request per live DEX or CEX connection even with partial failure', async () => {
 const calls = [];
 const rows = [
  {connectionId: 'dex', mode: 'live'}, {connectionId: 'cex', mode: 'live'},
  {connectionId: 'dex', mode: 'live'}, {connectionId: 'paper', mode: 'paper'},
 ];
 const result = await stopAgentConnections(async (method, {connectionId}) => {
  calls.push([method, connectionId]);
  if (connectionId === 'dex') throw Error('unconfirmed');
  return {connectionId, authorizationRevoked: true, processStopped: true, exchangeDisconnected: true};
 }, rows, row => row.mode === 'live');
 assert.deepEqual(calls, [['agent-stop', 'dex'], ['agent-stop', 'cex']]);
 assert.deepEqual(result, {attempted: 2, revoked: 1, stopped: 1, disconnected: 1});
 assert.match(describeAgentStop(result), /1 of 2/);
});

test('dashboard requires fresh, bounded principal and signed P&L without extra fields', () => {
 const feed = {currency: 'USD', principalMinor: '10000', pnlMinor: '-21', observedAt: 50000};
 assert.equal(validAgentTradePerformance(feed, 50001), true);
 assert.equal(validAgentTradePerformance(feed, 80001), false);
 assert.equal(validAgentTradePerformance(feed, 49999), false);
 for (const change of [{principalMinor: '-5'}, {pnlMinor: '1e3'}, {principalMinor: '5\n'}, {pnlMinor: '-5\n'}, {currency: 'USD\n'}, {credentialRef: 'fixture'}])
  assert.equal(validAgentTradePerformance({...feed, ...change}, 50001), false);
});

test('protected performance adds separate allocations and denies ambiguous totals', () => {
 const scope = {accountId: 'a', agentId: 'agent', ownerDeviceId: 'device', sessionId: 'session', requestId: 'r'};
 const row = {currency: 'USD', principalMinor: '10000', pnlMinor: '-21', observedAt: 50000};
 const first = {...row, allocationRef: 'a'.repeat(64)};
 const second = {...row, allocationRef: 'b'.repeat(64), pnlMinor: '31', observedAt: 49990};
 const ledger = {scopeDigest: digest(scope), rows: [first,second]};
 const empty = projectAgentTradePerformance(scope,{...ledger,rows:[],observedAt:50000},50001).performance;
 assert.deepEqual(empty,{active:false,observedAt:50000});
 assert.equal(validAgentTradePerformance(empty,50001),true);
 assert.equal(validAgentTradePerformance(empty,80001),false);
 assert.throws(() => projectAgentTradePerformance(scope,{...ledger,rows:[]},50001));
 assert.throws(() => projectAgentTradePerformance(scope,{...ledger,rows:[{allocationRef:first.allocationRef,active:false,observedAt:50000}]},50001), {message:'TEE_PROTECTED_EXECUTION_UNCERTAIN'});
 assert.deepEqual(projectAgentTradePerformance(scope,ledger,50001).performance,
                  {currency:'USD',principalMinor:'20000',pnlMinor:'10',observedAt:49990});
 assert.throws(() => projectAgentTradePerformance({...scope,accountId:'other'},ledger,50001));
 for (const extra of [first,{...second,currency:'EUR'},{...second,observedAt:1},
  {...second,allocationRef:'0'.repeat(64)},{...second,allocationRef:second.allocationRef+'\n'}])
  assert.throws(() => projectAgentTradePerformance(scope,{...ledger,rows:[first,extra]},50001));
});


test('protected stop discovery exposes only exact deduplicated connection pointers', () => {
 const connection = {connectionId:'12345678-1234-1234-1234-123456789abc',
  exchangeId:'kraken',network:'Exchange account',mode:'live'};
 const accepts = rows => allowsTradingResult('agent-stoppable-connections', rows);
 assert.equal(accepts([connection]),true);
 assert.equal(accepts([]),true);
 for (const rows of [[connection,connection], [connection,{...connection,connectionId:connection.connectionId.toUpperCase()}],
  Array(1), [{...connection,exchangeId:'unknown'}], [{...connection,network:'Ethereum'}],
  [{...connection,accountId:'public-fixture'}],
  [{...connection,network:'Exchange account\n'}], [{...connection,mode:'unknown'}],
  [{...connection,connectionId:'wrong'}]])
  assert.equal(accepts(rows),false);
});
