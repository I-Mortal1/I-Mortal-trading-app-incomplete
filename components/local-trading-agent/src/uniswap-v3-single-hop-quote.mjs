import {Interface, solidityPacked} from 'ethers';

const quoter = new Interface([
 'function quoteExactInput(bytes path,uint256 amountIn) returns (uint256,uint160[],uint32[],uint256)',
]);
const minPriceLimit = 4295128740n;
const maxPriceLimit = 1461446703485210103287273052203988822378723970341n;
const signedAmountLimit = 1n << 255n;

export function encodeUniswapV3SingleHopQuote({tokenIn, tokenOut, fee}, amountIn) {
 if (typeof amountIn !== 'bigint' || amountIn <= 0n || amountIn >= signedAmountLimit)
  throw Error('INVALID_BASE_UNIT_AMOUNT');
 const path = solidityPacked(['address', 'uint24', 'address'], [tokenIn, fee, tokenOut]);
 return quoter.encodeFunctionData('quoteExactInput', [path, amountIn]);
}

export function decodeUniswapV3SingleHopQuote(raw) {
 try {
  // Four head words and two one-element arrays occupy eight words.
  if (typeof raw !== 'string' || raw.length !== 514 || !/^0x[0-9a-f]{512}$/i.test(raw)) throw Error();
  const [amount, prices, ticks, gas] = quoter.decodeFunctionResult('quoteExactInput', raw);
  if (prices.length !== 1 || ticks.length !== 1 || amount <= 0n || amount >= signedAmountLimit ||
      gas <= 0n || prices[0] <= minPriceLimit || prices[0] >= maxPriceLimit) throw Error();
  if (quoter.encodeFunctionResult('quoteExactInput', [amount, prices, ticks, gas]) !== raw.toLowerCase())
   throw Error();
  return amount;
 } catch {
  throw Error('UNISWAP_QUOTE_RESULT_REJECTED');
 }
}
