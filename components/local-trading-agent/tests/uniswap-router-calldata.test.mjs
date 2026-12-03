import assert from 'node:assert/strict';
import test from 'node:test';
import {AbiCoder, Interface, solidityPacked} from 'ethers';
import {encodeUniswapV3ExactInput} from '../src/uniswap-router-calldata.mjs';

const config = {
  wallet: '0x' + '1'.repeat(40),
  tokenIn: '0x' + '2'.repeat(40),
  tokenOut: '0x' + '3'.repeat(40),
  fee: 3000,
};
const execute = new Interface(['function execute(bytes,bytes[],uint256) payable']);
const fields = ['address', 'uint256', 'uint256', 'bytes', 'bool'];
const path = solidityPacked(['address', 'uint24', 'address'], [config.tokenIn, config.fee, config.tokenOut]);
const values = [config.wallet, 1000n, 1990n, path, true];

test('Uniswap router 2.0 retains the five-field command layout', () => {
  const input = AbiCoder.defaultAbiCoder().encode(fields, values);
  const expected = execute.encodeFunctionData('execute', ['0x00', [input], 1234]);
  assert.equal(encodeUniswapV3ExactInput(config, 1000n, 1990n, 1234), expected);
  assert.equal(encodeUniswapV3ExactInput({...config, routerVersion:'2.0'}, 1000n, 1990n, 1234), expected);
});

test('Uniswap router 2.1.x binds one per-hop floor into the exact input command', () => {
  const input = AbiCoder.defaultAbiCoder().encode([...fields, 'uint256[]'], [...values, [199n * 10n**34n]]);
  const expected = execute.encodeFunctionData('execute', ['0x00', [input], 1234]);
  for (const routerVersion of ['2.1.1', '2.1.2']) {
    assert.equal(encodeUniswapV3ExactInput({...config, routerVersion}, 1000n, 1990n, 1234), expected);
  }
});

test('Uniswap router encoding denies unknown versions and unrepresentable hop floors', () => {
  assert.throws(() => encodeUniswapV3ExactInput({...config, routerVersion:'future'}, 1000n, 1990n, 1234),
    /UNSUPPORTED_UNISWAP_ROUTER_VERSION/);
  assert.throws(() => encodeUniswapV3ExactInput({...config, routerVersion:'2.1.2'}, 10n**37n, 1n, 1234),
    /INVALID_UNISWAP_MINIMUM_HOP_PRICE/);
});
