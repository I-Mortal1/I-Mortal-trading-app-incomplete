import {canonicalNetwork} from './network-directory.mjs';
import {walletIntent} from './wallet-execution.mjs';
// Native Circle-issued USDC mainnet deployments, verified 2026-10-25:
// https://developers.circle.com/stablecoins/usdc-contract-addresses
const usdc=Object.freeze({eth:'0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',base:'0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',arbitrum:'0xaf88d065e77c8cC2239327C5EDb3A432268e5831',optimism:'0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85',polygon_pos:'0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359',solana:'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'});
export function configuredWalletToken(symbol,network){
 const id=canonicalNetwork(network),native={eth:'ETH',base:'ETH',arbitrum:'ETH',optimism:'ETH',polygon_pos:'POL',bsc:'BNB',solana:'SOL'}[id];
 if(symbol===native)return Object.freeze({source:'configured',symbol,name:symbol,network:id,address:'',decimals:id==='solana'?9:18});
 if(symbol==='USDC'&&usdc[id])return Object.freeze({source:'circle',symbol,name:'USD Coin',network:id,address:usdc[id],decimals:6});
 return null;
}
export function cryptoSale(token,amount,output){
 const network=canonicalNetwork(token?.network);
 if(!output||canonicalNetwork(output.network)!==network)throw Error('Choose a receiving token on the same network.');
 const identity=item=>item.address?(network==='solana'?item.address:item.address.toLowerCase()):'native:'+item.symbol;
 if(identity(token)===identity(output))throw Error('Choose a different receiving token.');
 const venue=network==='solana'?'jupiter':'uniswap';
 walletIntent({action:'swap',network,token,output,amount,exchangeId:venue});
 return Object.freeze({token:Object.freeze({...token,network}),output:Object.freeze({...output,network}),amount,exchangeId:venue});
}
export function stablecoinSale(token,amount){
 const network=canonicalNetwork(token?.network),output=configuredWalletToken('USDC',network);
 if(!output)throw Error('Select a token on a network with a verified USDC deployment.');
 return cryptoSale(token,amount,output);
}
export function saleTokenSelection(token,amount){
 const network=canonicalNetwork(token?.network),exchangeId=network==='solana'?'jupiter':'uniswap';
 walletIntent({action:'sell',network,token,amount,exchangeId});
 return Object.freeze({token:Object.freeze({...token,network}),output:null,amount,exchangeId});
}
export function bindWalletSell({getToken,getAmount,openSwap,doc=document}){
 const $=id=>doc.getElementById(id),panel=$('sell-methods'),method=$('sell-method'),crypto=$('sell-crypto-panel'),cash=$('sell-cash-panel'),notice=$('transaction-notice');
 const render=()=>{const fiat=method.value==='fiat';crypto.hidden=fiat;cash.hidden=!fiat;};
 method.addEventListener('change',render);
 doc.defaultView.addEventListener('imortal-transaction-open',event=>{panel.hidden=event.detail?.action!=='sell';if(!panel.hidden){method.value='crypto';render();}});
 $('sell-crypto-continue').addEventListener('click',()=>{try{openSwap(stablecoinSale(getToken(),getAmount()));}catch{notice.textContent='Choose a supported asset and a positive amount. Its verified same-network USDC destination is required; selling USDC to itself is not supported.';}});
 $('sell-other-continue').addEventListener('click',()=>{try{openSwap(saleTokenSelection(getToken(),getAmount()),{chooseOutput:true});}catch{notice.textContent='Choose a supported asset and a positive amount before selecting another receiving token.';}});
 render();
}
