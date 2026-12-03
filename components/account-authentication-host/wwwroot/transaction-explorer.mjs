// Transaction links only. This roster does not enable any quote, signing or execution route.
const explorers = new Map([
 ['1', ['Ethereum', 'Etherscan', 'https://etherscan.io/tx/']],
 ['10', ['Optimism', 'Optimism Etherscan', 'https://optimistic.etherscan.io/tx/']],
 ['56', ['BNB Chain', 'BscScan', 'https://bscscan.com/tx/']],
 ['100', ['Gnosis', 'GnosisScan', 'https://gnosisscan.io/tx/']],
 ['130', ['Unichain', 'Uniscan', 'https://uniscan.xyz/tx/']],
 ['137', ['Polygon', 'PolygonScan', 'https://polygonscan.com/tx/']],
 ['143', ['Monad', 'MonadVision', 'https://monadvision.com/tx/']],
 ['146', ['Sonic', 'SonicScan', 'https://sonicscan.org/tx/']],
 ['196', ['X Layer', 'OKLink', 'https://www.oklink.com/x-layer/evm/tx/']],
 ['232', ['Lens', 'Lens Explorer', 'https://explorer.lens.xyz/tx/']],
 ['288', ['Boba', 'BobaScan', 'https://bobascan.com/tx/']],
 ['314', ['Filecoin', 'Filecoin Blockscout', 'https://filecoin.blockscout.com/tx/']],
 ['324', ['ZKsync', 'ZKsync Explorer', 'https://explorer.zksync.io/tx/']],
 ['480', ['World Chain', 'WorldScan', 'https://worldscan.org/tx/']],
 ['999', ['HyperEVM', 'HyperEVMScan', 'https://hyperevmscan.io/tx/']],
 ['1284', ['Moonbeam', 'Moonscan', 'https://moonscan.io/tx/']],
 ['1301', ['Unichain Sepolia (testnet)', 'Unichain Sepolia Uniscan', 'https://sepolia.uniscan.xyz/tx/']],
 ['1329', ['Sei', 'SeiScan', 'https://seiscan.io/tx/']],
 ['1868', ['Soneium', 'Soneium Blockscout', 'https://soneium.blockscout.com/tx/']],
 ['4217', ['Tempo', 'Tempo Explorer', 'https://explore.tempo.xyz/tx/']],
 ['4326', ['MegaETH', 'MegaETH Blockscout', 'https://megaeth.blockscout.com/tx/']],
 ['4663', ['Robinhood Chain', 'Robinhood Chain Blockscout', 'https://robinhoodchain.blockscout.com/tx/']],
 ['5000', ['Mantle', 'MantleScan', 'https://mantlescan.xyz/tx/']],
 ['5042', ['Arc', 'Arc Explorer', 'https://explorer.arc.io/tx/']],
 ['8453', ['Base', 'BaseScan', 'https://basescan.org/tx/']],
 ['10143', ['Monad Testnet', 'Monad Testnet Explorer', 'https://testnet.monadvision.com/tx/']],
 ['42161', ['Arbitrum', 'Arbiscan', 'https://arbiscan.io/tx/']],
 ['42220', ['Celo', 'CeloScan', 'https://celoscan.io/tx/']],
 ['43114', ['Avalanche', 'Snowtrace', 'https://snowtrace.io/tx/']],
 ['44787', ['Celo Alfajores (testnet)', 'Alfajores CeloScan', 'https://alfajores.celoscan.io/tx/']],
 ['57073', ['Ink', 'Ink Explorer', 'https://explorer.inkonchain.com/tx/']],
 ['59144', ['Linea', 'LineaScan', 'https://lineascan.build/tx/']],
 ['84532', ['Base Sepolia (testnet)', 'Base Sepolia BaseScan', 'https://sepolia.basescan.org/tx/']],
 ['99901', ['Elysium', 'Elysium Explorer', 'https://elysium.kinetiq.xyz/explorer/tx/']],
 ['167000', ['Taiko', 'TaikoScan', 'https://taikoscan.io/tx/']],
 ['421614', ['Arbitrum Sepolia (testnet)', 'Arbitrum Sepolia Arbiscan', 'https://sepolia.arbiscan.io/tx/']],
 ['534352', ['Scroll', 'Scrollscan', 'https://scrollscan.com/tx/']],
 ['7777777', ['Zora', 'Zora Explorer', 'https://explorer.zora.energy/tx/']],
 ['11155111', ['Ethereum Sepolia (testnet)', 'Sepolia Etherscan', 'https://sepolia.etherscan.io/tx/']],
 ['11155420', ['OP Sepolia (testnet)', 'OP Sepolia Etherscan', 'https://sepolia-optimism.etherscan.io/tx/']],
 ['999999999', ['Zora Sepolia (testnet)', 'Zora Sepolia Explorer', 'https://sepolia.explorer.zora.energy/tx/']],
 ['solana:mainnet', ['Solana', 'Solscan', 'https://solscan.io/tx/']],
]);

export function validChainSettlement(value){
 if(!value||typeof value!=='object'||Array.isArray(value)||
    Object.keys(value).some(key=>!['chainId','transactionHash','blockNumber','blockHash','confirmedAt'].includes(key)))return false;
 const {chainId,transactionHash,blockNumber,blockHash,confirmedAt}=value;
 if(typeof chainId!=='string'||typeof transactionHash!=='string'||
    blockNumber!==undefined&&(!Number.isSafeInteger(blockNumber)||blockNumber<0)||
    confirmedAt!==undefined&&(!Number.isSafeInteger(confirmedAt)||confirmedAt<0||confirmedAt>8640000000000000))return false;
 if(chainId==='solana:mainnet')return /^[1-9A-HJ-NP-Za-km-z]{64,88}$/.exec(transactionHash)?.[0]===transactionHash&&
  (blockHash===undefined||typeof blockHash==='string'&&/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.exec(blockHash)?.[0]===blockHash);
 return /^[1-9]\d{0,15}$/.exec(chainId)?.[0]===chainId&&Number.isSafeInteger(Number(chainId))&&
  /^0x[0-9a-f]{64}$/i.exec(transactionHash)?.[0]===transactionHash&&
  (blockHash===undefined||typeof blockHash==='string'&&/^0x[0-9a-f]{64}$/i.exec(blockHash)?.[0]===blockHash);
}

export function transactionExplorer(settlement){
 if(!validChainSettlement(settlement))return null;
 const entry=explorers.get(settlement.chainId);
 if(!entry)return null;
 const [network,name,baseUrl]=entry;
 return {network,name,url:baseUrl+encodeURIComponent(settlement.transactionHash)};
}
