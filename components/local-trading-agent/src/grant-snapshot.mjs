// I_Mortal bounded immutable grant data. This neither verifies nor signs a grant.
import {snapshotNativeEnvelope} from './native-request-snapshot.mjs';
export function I_MortalGrantSnapshot(value){
 try{return snapshotNativeEnvelope({sourceOrigin:'https://local-grant.invalid',message:value}).message;}
 catch{throw Error('INVALID_TRADING_GRANT');}
}
// I_Mortal public binding metadata only; neither enrollment nor authority.
export function I_MortalDelegationBindingSnapshot(value){
 const result=I_MortalGrantSnapshot(value),required=['exchangeId','network','mode','delegatedSigner'];
 const deny=()=>{throw Error('INVALID_TRADING_GRANT');};
 if(required.some(key=>!Object.hasOwn(result,key))||Object.keys(result).some(key=>!required.includes(key)&&key!=='configuration'))deny();
 if(['exchangeId','network'].some(key=>typeof result[key]!=='string'||!result[key]||result[key].length>160)||!['paper','live'].includes(result.mode))deny();
 const signer=result.delegatedSigner,fields=['provider','agentId','keyAddress','keyRef'];
 if(!signer||typeof signer!=='object'||Array.isArray(signer)||Object.keys(signer).length!==4||fields.some(key=>typeof signer[key]!=='string'||!signer[key]||signer[key].length>160)||Object.keys(signer).some(key=>!fields.includes(key)))deny();
 const configuration=result.configuration??null;
 if(result.mode==='paper'&&configuration!==null)deny();
 if(configuration!==null){
  if(typeof configuration!=='object'||Array.isArray(configuration)||Object.keys(configuration).some(key=>!['executionRef','wallet','chainId','tokenIn','tokenOut'].includes(key)))deny();
  if(Object.values(configuration).some(item=>typeof item!=='string'&&typeof item!=='number'))deny();
 }
 return result;
}
