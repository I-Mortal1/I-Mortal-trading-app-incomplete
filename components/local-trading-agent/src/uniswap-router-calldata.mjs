import {AbiCoder, Interface, solidityPacked} from 'ethers';

const execute = new Interface(['function execute(bytes commands,bytes[] inputs,uint256 deadline) payable']);
const fields = ['address', 'uint256', 'uint256', 'bytes', 'bool'];

export function encodeUniswapV3ExactInput(config, amount, minimum, deadline) {
  const version = config.routerVersion;
  if (version !== undefined && version !== '2.0' && version !== '2.1.1' && version !== '2.1.2') {
    throw new Error('UNSUPPORTED_UNISWAP_ROUTER_VERSION');
  }
  const path = solidityPacked(['address', 'uint24', 'address'], [config.tokenIn, config.fee, config.tokenOut]);
  const values = [config.wallet, amount, minimum, path, true];
  const hopPricing = version === '2.1.1' || version === '2.1.2';
  if (hopPricing) {
    // The path is one hop, so the output floor also bounds its raw-unit price.
    const minimumPrice = minimum * 10n**36n / amount;
    if (minimumPrice <= 0n) throw new Error('INVALID_UNISWAP_MINIMUM_HOP_PRICE');
    values.push([minimumPrice]);
  }
  const input = AbiCoder.defaultAbiCoder().encode(hopPricing ? [...fields, 'uint256[]'] : fields, values);
  return execute.encodeFunctionData('execute', ['0x00', [input], deadline]);
}
