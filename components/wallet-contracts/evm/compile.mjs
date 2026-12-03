import {createRequire} from 'node:module';import {readFileSync,mkdirSync,writeFileSync} from 'node:fs';import {fileURLToPath} from 'node:url';import {resolve,dirname} from 'node:path';
const root=fileURLToPath(new URL('../',import.meta.url));
export function compile(extra={}){
 // I_Mortal: shared contracts serve all five platforms/browser. No caller flag,
 // environment override or successful source audit grants build admission.
 throw new Error('I_Mortal_PREBUILD_SECURITY_DENIED');
 // Retain the compiler implementation for independently reviewed admission.
 // Loading solc must remain after the denial, including for imported callers.
 const solc=createRequire(import.meta.url)('solc');
 const sources={...extra};for(const file of ['DeviceWallet.sol','V2SwapAdapter.sol','ScopedDexSwapAdapter.sol','WalletFactory.sol','TeeWalletFactory.sol','TeeWalletFactoryV2.sol','CompletedTradeFeeCollector.sol','RecoverableDeviceWalletV3.sol','TeeWalletFactoryV3.sol','SharedCustodyWalletV1.sol'])sources[file]={content:readFileSync(resolve(root,'evm/contracts',file),'utf8')};
 const result=JSON.parse(solc.compile(JSON.stringify({language:'Solidity',sources,settings:{optimizer:{enabled:true,runs:200},viaIR:true,evmVersion:'cancun',metadata:{bytecodeHash:'none'},outputSelection:{'*':{'':['ast'],'*':['abi','storageLayout','evm.bytecode.object','evm.deployedBytecode.object','evm.deployedBytecode.immutableReferences']}}}}),{import:path=>{try{return{contents:readFileSync(resolve(root,'node_modules',path),'utf8')};}catch{return{error:'Import unavailable: '+path};}}}));
 const failures=result.errors?.filter(item=>item.severity==='error')??[];if(failures.length)throw Error(failures.map(item=>item.formattedMessage).join('\n'));return result;
}
if(process.argv[1]===fileURLToPath(import.meta.url)){const result=compile();const solc=createRequire(import.meta.url)('solc');mkdirSync(resolve(root,'evm/artifacts'),{recursive:true});for(const [file,contracts]of Object.entries(result.contracts))if(!file.startsWith('@'))for(const [name,artifact]of Object.entries(contracts))writeFileSync(resolve(root,'evm/artifacts',name+'.json'),JSON.stringify({compiler:solc.version(),evmVersion:'cancun',...artifact},null,2)+'\n');console.log('Compiled wallet, factory and V2 adapter with',solc.version());}
