// Build-time public release extraction. Runtime verification never imports solc.
export function buildV3DeploymentRelease(compiled){
 const declarations=new Map();
 function walk(node){if(!node||typeof node!=='object')return;
  if(node.nodeType==='VariableDeclaration'&&node.mutability==='immutable')declarations.set(String(node.id),node.name);
  for(const value of Object.values(node)){if(Array.isArray(value))value.forEach(walk);else if(value&&typeof value==='object')walk(value);}
 }
 for(const source of Object.values(compiled.sources))walk(source.ast);
 const names=['RecoverableDeviceWalletV3','TeeWalletFactoryV3','TeeExecutionGatewayV2'];
 const contracts={};
 for(const name of names){
  const artifact=Object.values(compiled.contracts).find(c=>c[name])?.[name];if(!artifact)throw Error('V3_RELEASE_ARTIFACT_REQUIRED');
  const immutableSlots={};
  for(const [id,locations] of Object.entries(artifact.evm.deployedBytecode.immutableReferences)){
   const label=declarations.get(id);if(!label||Object.hasOwn(immutableSlots,label))throw Error('AMBIGUOUS_IMMUTABLE_LAYOUT');
   immutableSlots[label]=locations;
  }
  contracts[name]={abi:artifact.abi,creationCode:'0x'+artifact.evm.bytecode.object,
   runtimeTemplate:'0x'+artifact.evm.deployedBytecode.object,immutableSlots,storageLayout:artifact.storageLayout};
 }
 return {protocol:'imortal-device-wallet-release-v3',contracts};
}
