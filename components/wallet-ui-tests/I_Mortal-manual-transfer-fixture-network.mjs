import assert from 'node:assert/strict';

const networks={
 base:{chainId:'8453',name:'Base',explorer:'https://basescan.org/tx/'},
 eth:{chainId:'1',name:'Ethereum',explorer:'https://etherscan.io/tx/'},
 arbitrum:{chainId:'42161',name:'Arbitrum',explorer:'https://arbiscan.io/tx/'},
 optimism:{chainId:'10',name:'Optimism',explorer:'https://optimistic.etherscan.io/tx/'},
 polygon_pos:{chainId:'137',name:'Polygon',explorer:'https://polygonscan.com/tx/'},
 bsc:{chainId:'56',name:'BNB Chain',explorer:'https://bscscan.com/tx/'},
 avax:{chainId:'43114',name:'Avalanche',explorer:'https://snowtrace.io/tx/'},
 unichain:{chainId:'130',name:'Unichain',explorer:'https://uniscan.xyz/tx/'},
 'world-chain':{chainId:'480',name:'World Chain',explorer:'https://worldscan.org/tx/'},
 soneium:{chainId:'1868',name:'Soneium',explorer:'https://soneium.blockscout.com/tx/'},
 ink:{chainId:'57073',name:'Ink',explorer:'https://explorer.inkonchain.com/tx/'},
 zora:{chainId:'7777777',name:'Zora',explorer:'https://explorer.zora.energy/tx/'},
 linea:{chainId:'59144',name:'Linea',explorer:'https://lineascan.build/tx/'},
 monad:{chainId:'143',name:'Monad',explorer:'https://monadvision.com/tx/'},
 'x-layer':{chainId:'196',name:'X Layer',explorer:'https://www.oklink.com/x-layer/evm/tx/'},
 robinhood:{chainId:'4663',name:'Robinhood Chain',explorer:'https://robinhoodchain.blockscout.com/tx/'},
 celo:{chainId:'42220',name:'Celo',explorer:'https://celoscan.io/tx/'},
 megaeth:{chainId:'4326',name:'MegaETH',explorer:'https://megaeth.blockscout.com/tx/'},
 arc:{chainId:'5042',name:'Arc',explorer:'https://explorer.arc.io/tx/'},
 tempo:{chainId:'4217',name:'Tempo',explorer:'https://explore.tempo.xyz/tx/'},
 elysium:{chainId:'99901',name:'Elysium',explorer:'https://elysium.kinetiq.xyz/explorer/tx/'},
 zksync:{chainId:'324',name:'ZKsync',explorer:'https://explorer.zksync.io/tx/'},
};
export const walletNetwork=process.env.IMORTAL_UI_FIXTURE_NETWORK??'base';
assert.ok(Object.hasOwn(networks,walletNetwork),'Unsupported transfer fixture network');
export const {chainId,name:networkName,explorer}=networks[walletNetwork];
export const wireChainId='0x'+BigInt(chainId).toString(16);
export const otherWalletNetwork=walletNetwork==='base'?'eth':'base';
export const otherWireChainId='0x'+BigInt(networks[otherWalletNetwork].chainId).toString(16);
