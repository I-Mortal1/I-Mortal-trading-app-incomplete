import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import test from 'node:test';
import {Interface} from 'ethers';
import {createVM} from '@ethereumjs/vm';
import {createCustomCommon, Hardfork, Mainnet} from '@ethereumjs/common';
import {Account, bytesToHex, createAddressFromString, hexToBytes} from '@ethereumjs/util';

// Public P-256 test points G and 2G. This fixture never signs.
const points = [
 '0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',
 '0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5',
 '0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978',
 '0x07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1',
];

export async function createDisposableBaseWallet(artifactPath) {
 assert.ok(artifactPath, 'Supply the reviewed factory artifact');
 const artifact = JSON.parse(readFileSync(artifactPath, 'utf8'));
 const factory = new Interface(artifact.abi);
 const common = createCustomCommon({chainId: 8453}, Mainnet, {hardfork: Hardfork.Cancun});
 const vm = await createVM({common});
 const developer = createAddressFromString('0x' + '11'.repeat(20));
 const outsider = createAddressFromString('0x' + '22'.repeat(20));
 await vm.stateManager.putAccount(developer, new Account());
 await vm.stateManager.putAccount(outsider, new Account());
 const run = (caller, data, to) => vm.evm.runCall({caller, to, data: hexToBytes(data), gasLimit: 30_000_000n});
 const init = factory.encodeDeploy([developer.toString(), outsider.toString(), '0x' + '33'.repeat(32), 86400, 86400]);
 const deployment = await run(developer, '0x' + artifact.evm.bytecode.object + init.slice(2));
 assert.equal(deployment.execResult.exceptionError, undefined);
 const target = deployment.createdAddress;
 const args = ['0x' + '44'.repeat(32), ...points];
 const call = factory.encodeFunctionData('create', args);
 assert.ok((await run(outsider, call, target)).execResult.exceptionError);
 const created = await run(developer, call, target);
 assert.equal(created.execResult.exceptionError, undefined);
 const [wallet] = factory.decodeFunctionResult('create', bytesToHex(created.execResult.returnValue));
 assert.ok((await vm.stateManager.getCode(createAddressFromString(wallet))).length > 0);
 const prediction = await run(developer, factory.encodeFunctionData('predict', args), target);
 assert.equal(prediction.execResult.exceptionError, undefined);
 assert.equal(factory.decodeFunctionResult('predict', bytesToHex(prediction.execResult.returnValue))[0], wallet);
 const gatewayResult = await run(developer, factory.encodeFunctionData('gateway'), target);
 assert.equal(gatewayResult.execResult.exceptionError, undefined);
 const [gatewayAddress] = factory.decodeFunctionResult('gateway', bytesToHex(gatewayResult.execResult.returnValue));
 const gateway = new Interface(['function wallets(address) view returns (bool)']);
 const registration = await run(developer, gateway.encodeFunctionData('wallets', [wallet]), createAddressFromString(gatewayAddress));
 assert.equal(registration.execResult.exceptionError, undefined);
 assert.equal(gateway.decodeFunctionResult('wallets', bytesToHex(registration.execResult.returnValue))[0], true);
 return wallet;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
 test('Base fixture factory creates and registers a disposable wallet', async () => {
  const wallet = await createDisposableBaseWallet(process.argv[2]);
  console.log(`DISPOSABLE_BASE_WALLET=${wallet}`);
 });
}
