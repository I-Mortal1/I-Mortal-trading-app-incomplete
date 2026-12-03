import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {concat, keccak256, toUtf8Bytes, zeroPadValue} from 'ethers';

const accountCodeStorage = '0x0000000000000000000000000000000000008002';
const circleImplementationSlot = 0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3n;

function snapshotRouteRecord(value, fields, invalid = 'INVALID_ZKSYNC_ROUTE_REVIEW_BINDING') {
 if (!value || typeof value !== 'object' || types.isProxy(value) ||
     Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== fields.length) {
  throw Error(invalid);
 }
 return Object.fromEntries(fields.map(field => {
  const descriptor = Object.getOwnPropertyDescriptor(value, field);
  if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw Error('INVALID_ZKSYNC_ROUTE_REVIEW_BINDING');
  return [field, descriptor.value];
 }));
}

const routeRoles = ['router', 'quoterV2', 'factory', 'permit2', 'pool', 'weth'];
const usdcFields = ['proxy', 'proxyHash', 'implementation', 'implementationHash'];

export function snapshotZkSyncRouteReview(value) {
 const snapshot = snapshotRouteRecord(value, ['contracts', 'usdc', 'fee', 'blockNumber', 'blockHash']);
 const records = snapshotRouteRecord(snapshot.contracts, routeRoles);
 snapshot.contracts = Object.fromEntries(routeRoles.map(role => [role, snapshotRouteRecord(records[role], ['address', 'hash'])]));
 snapshot.usdc = snapshotRouteRecord(snapshot.usdc, usdcFields);
 return snapshot;
}

// Constructed native EraVM bytecode only. EVM interpreter code uses a different format.
export function eraVmCodeHash(bytecode) {
 if (typeof bytecode !== 'string' || bytecode.length > 2 + 65535 * 64 ||
     !/^0x(?:[0-9a-fA-F]{64})+$/.test(bytecode)) {
  throw Error('INVALID_ERA_VM_BYTECODE');
 }
 const words = (bytecode.length - 2) / 64;
 if (words % 2 !== 1) throw Error('INVALID_ERA_VM_BYTECODE');
 const digest = createHash('sha256').update(Buffer.from(bytecode.slice(2), 'hex')).digest('hex');
 return `0x0100${words.toString(16).padStart(4, '0')}${digest.slice(8)}`;
}

// Review-only prediction for the V3 wallet's eight static ABI constructor
// arguments. The caller must independently pin the native factory dependency.
export function predictEraVmV3WalletAddress(factory, salt, walletBytecode, constructorInput) {
 if (typeof factory !== 'string' || !/^0x[0-9a-f]{40}$/i.test(factory) || /^0x0{40}$/i.test(factory) ||
     typeof salt !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(salt) ||
     typeof constructorInput !== 'string' || !/^0x[0-9a-fA-F]{512}$/.test(constructorInput)) {
  throw Error('INVALID_ERA_VM_WALLET_PREDICTION_INPUT');
 }
 const digest = keccak256(concat([
  keccak256(toUtf8Bytes('zksyncCreate2')),
  zeroPadValue(factory, 32),
  salt,
  eraVmCodeHash(walletBytecode),
  keccak256(constructorInput),
 ]));
 return '0x' + digest.slice(-40);
}

// Review an already pinned bytecode observation against an independently read
// AccountCodeStorage value. The caller supplies and verifies the block identity.
export function verifyEraVmCodeObservation(bytecode, expectedHash, storageHash) {
 if (typeof expectedHash !== 'string' || !/^0x0100[0-9a-f]{60}$/.test(expectedHash) ||
     storageHash !== expectedHash || eraVmCodeHash(bytecode) !== expectedHash) {
  throw Error('ERA_VM_CODE_IDENTITY_MISMATCH');
 }
 return true;
}

// Read-only review for ZKsync Era mainnet. The expected identity and finalized
// block come from the caller's reviewed record, never from the inspected RPC.
export async function reviewZkSyncRouter({provider, router, expectedHash, blockNumber, blockHash}) {
 if (typeof router !== 'string' || !/^0x[0-9a-f]{40}$/i.test(router) || /^0x0{40}$/i.test(router) ||
     typeof expectedHash !== 'string' || !/^0x0100[0-9a-f]{60}$/.test(expectedHash) ||
     !Number.isSafeInteger(blockNumber) || blockNumber < 1 ||
     typeof blockHash !== 'string' || !/^0x[0-9a-f]{64}$/.test(blockHash) || /^0x0{64}$/.test(blockHash)) {
  throw Error('INVALID_ZKSYNC_ROUTER_REVIEW_BINDING');
 }
 if ((await provider.getNetwork()).chainId !== 324n) throw Error('ZKSYNC_ROUTER_CHAIN_MISMATCH');
 const before = await provider.getBlock(blockNumber);
 const finalized = await provider.getBlock('finalized');
 if (before?.number !== blockNumber || before.hash !== blockHash ||
     !Number.isSafeInteger(finalized?.number) || finalized.number < blockNumber) {
  throw Error('ZKSYNC_ROUTER_BLOCK_MISMATCH');
 }
 const [bytecode, storedHash] = await Promise.all([
  provider.getCode(router, blockNumber),
  provider.getStorage(accountCodeStorage, BigInt(router), blockNumber),
 ]);
 verifyEraVmCodeObservation(bytecode, expectedHash, storedHash);
 const after = await provider.getBlock(blockNumber);
 if (after?.number !== blockNumber || after.hash !== blockHash) throw Error('ZKSYNC_ROUTER_BLOCK_MISMATCH');
 return Object.freeze({chainId: 324, router, expectedHash, blockNumber, blockHash, executionAccepted: false});
}

// Both expected identities come from the reviewed record. This check is
// specific to Circle's FiatTokenProxy layout on the ZKsync review path.
export async function reviewZkSyncUsdcProxy({provider, proxy, proxyHash, implementation, implementationHash, blockNumber, blockHash}) {
 if (typeof proxy !== 'string' || typeof implementation !== 'string' || !/^0x[0-9a-f]{40}$/i.test(implementation) ||
     /^0x0{40}$/i.test(implementation) || implementation.toLowerCase() === proxy.toLowerCase() ||
     typeof implementationHash !== 'string' || !/^0x0100[0-9a-f]{60}$/.test(implementationHash)) {
  throw Error('INVALID_ZKSYNC_USDC_IMPLEMENTATION');
 }
 await reviewZkSyncRouter({provider, router: proxy, expectedHash: proxyHash, blockNumber, blockHash});
 const expectedSlot = '0x' + implementation.slice(2).toLowerCase().padStart(64, '0');
 const readImplementation = () => provider.getStorage(proxy, circleImplementationSlot, blockNumber);
 if (await readImplementation() !== expectedSlot) throw Error('ZKSYNC_USDC_IMPLEMENTATION_MISMATCH');
 await reviewZkSyncRouter({provider, router: implementation, expectedHash: implementationHash, blockNumber, blockHash});
 if (await readImplementation() !== expectedSlot) throw Error('ZKSYNC_USDC_IMPLEMENTATION_MISMATCH');
 const after = await provider.getBlock(blockNumber);
 if (after?.number !== blockNumber || after.hash !== blockHash) throw Error('ZKSYNC_ROUTER_BLOCK_MISMATCH');
 return Object.freeze({chainId: 324, proxy, proxyHash, implementation, implementationHash, blockNumber, blockHash, executionAccepted: false});
}

// Compose the public deployment checks for the reviewed WETH/USDC route.
// Every pin is supplied by the review record and checked at the same block.
export async function reviewZkSyncV3Route({provider, contracts, usdc, fee, blockNumber, blockHash}) {
 const roles = routeRoles;
 if (!contracts || !usdc || ![100, 500, 3000, 10000].includes(fee)) {
  throw Error('INCOMPLETE_ZKSYNC_ROUTE_REVIEW');
 }
 const records = snapshotRouteRecord(contracts, roles, 'INCOMPLETE_ZKSYNC_ROUTE_REVIEW');
 const pins = roles.map(role => {
  const {address, hash} = snapshotRouteRecord(records[role], ['address', 'hash']);
  if (typeof address !== 'string' || !/^0x[0-9a-f]{40}$/i.test(address) ||
      /^0x0{40}$/i.test(address) || typeof hash !== 'string' || !/^0x0100[0-9a-f]{60}$/.test(hash)) {
   throw Error('INVALID_ZKSYNC_ROUTE_REVIEW_BINDING');
  }
  return {role, address, hash};
 });
 const {proxy, proxyHash, implementation, implementationHash} = snapshotRouteRecord(usdc, usdcFields);
 const addresses = [...pins.map(pin => pin.address), proxy, implementation];
 if (addresses.some(address => typeof address !== 'string' || !/^0x[0-9a-f]{40}$/i.test(address) || /^0x0{40}$/i.test(address)) ||
     new Set(addresses.map(address => address.toLowerCase())).size !== addresses.length ||
     [proxyHash, implementationHash].some(hash => typeof hash !== 'string' || !/^0x0100[0-9a-f]{60}$/.test(hash))) {
  throw Error('INVALID_ZKSYNC_ROUTE_REVIEW_BINDING');
 }
 const identities = [];
 for (const {role, address, hash} of pins) {
  const result = await reviewZkSyncRouter({provider, router: address, expectedHash: hash, blockNumber, blockHash});
  identities.push(Object.freeze({role, address: result.router, hash: result.expectedHash}));
 }
 const token = await reviewZkSyncUsdcProxy({provider, proxy, proxyHash, implementation, implementationHash, blockNumber, blockHash});
 const pool = pins.find(pin => pin.role === 'pool').address;
 const weth = pins.find(pin => pin.role === 'weth').address;
 const factory = pins.find(pin => pin.role === 'factory').address;
 const [token0, token1] = [weth.toLowerCase(), proxy.toLowerCase()].sort();
 const word = value => value.toString(16).replace(/^0x/, '').padStart(64, '0');
 const read = (to, data) => provider.call({to, data, blockTag: blockNumber});
 const expected = [word(token0), word(token1), word(fee), word(18), word(6), word(pool.toLowerCase())];
 const observed = await Promise.all([
  read(pool, '0x0dfe1681'),
  read(pool, '0xd21220a7'),
  read(pool, '0xddca3f43'),
  read(weth, '0x313ce567'),
  read(proxy, '0x313ce567'),
  read(factory, '0x1698ee82' + word(token0) + word(token1) + word(fee)),
 ]);
 if (observed.some((value, index) => value !== '0x' + expected[index])) throw Error('ZKSYNC_ROUTE_POOL_BINDING_MISMATCH');
 const after = await provider.getBlock(blockNumber);
 if (after?.number !== blockNumber || after.hash !== blockHash) throw Error('ZKSYNC_ROUTER_BLOCK_MISMATCH');
 return Object.freeze({chainId: 324, blockNumber, blockHash, identities: Object.freeze(identities), usdc: token, pool, fee, executionAccepted: false});
}
