// Ethereum mainnet addresses from the Uniswap default token list, checked 2026-10-14.
// https://github.com/Uniswap/default-token-list/blob/main/src/tokens/mainnet.json
export const swapTokens=Object.freeze([
 ['ETH','Ether','ETH',18],
 ['WETH','Wrapped Ether','0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2',18],
 ['USDC','USD Coin','0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',6],
 ['USDT','Tether USD','0xdAC17F958D2ee523a2206206994597C13D831ec7',6],
 ['DAI','Dai','0x6B175474E89094C44Da98b954EedeAC495271d0F',18],
 ['WBTC','Wrapped Bitcoin','0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599',8],
 ['UNI','Uniswap','0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984',18],
 ['LINK','Chainlink','0x514910771AF9Ca656af840dff83E8264EcF986CA',18],
 ['AAVE','Aave','0x7Fc66500c84A76Ad7e9c93437bFc5Ac33E2DDaE9',18],
 ['CRV','Curve DAO','0xD533a949740bb3306d119CC777fa900bA034cd52',18],
 ['COMP','Compound','0xc00e94Cb662C3520282E6f5717214004A7f26888',18]
].map(([symbol,name,address,decimals])=>Object.freeze({symbol,name,address,decimals})));
export function swapLink(input,output,amount){
 const sell=swapTokens.find(token=>token.symbol===input),buy=swapTokens.find(token=>token.symbol===output);
 if(!sell||!buy)throw new Error('Choose a supported Ethereum token.');
 if(sell===buy)throw new Error('Choose two different tokens.');
 const value=amount.trim();
 if(!/^\d+(?:\.\d+)?$/.test(value)||value.length>80||!/[1-9]/.test(value))throw new Error('Enter an amount greater than zero.');
 if((value.split('.')[1]?.length??0)>sell.decimals)throw new Error(`${sell.symbol} supports up to ${sell.decimals} decimal places.`);
 if(value.split('.')[0].replace(/^0+/,'').length>77||BigInt(value.replace('.','').padEnd(value.replace('.','').length+sell.decimals-(value.split('.')[1]?.length??0),'0'))>2n**256n-1n)throw new Error('Amount exceeds the supported token range.');
 const query=new URLSearchParams({chain:'mainnet',inputCurrency:sell.address,outputCurrency:buy.address,exactField:'input',exactAmount:value});
 return 'https://app.uniswap.org/#/swap?'+query;
}
