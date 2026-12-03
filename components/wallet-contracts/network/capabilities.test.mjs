import test from 'node:test';import assert from 'node:assert/strict';import {describeNetwork,createChainCapabilityGate} from './capabilities.mjs';
test('EVM routes preserve exact chain ID and are never activated by metadata',()=>{assert.equal(describeNetwork('base').chainId,8453);assert.equal(describeNetwork('eth').chainId,1);assert.equal(describeNetwork('base').live,false);assert.equal(describeNetwork('arbitrum').implementation,'device-wallet-v1');});
test('unknown and other chain families cannot fall back to EVM',async()=>{const gate=createChainCapabilityGate({verifyInstalledBinding:async()=>true});for(const network of ['unknown-chain','sui','tron','ton','cardano','xrp']){assert.equal(describeNetwork(network).implementation,null);await assert.rejects(gate({network,operation:'send',context:{verified:true}}),/UNSUPPORTED/);}});
test('receive inspection requires independently verified installed network binding',async()=>{const deny=createChainCapabilityGate({verifyInstalledBinding:async()=>false});await assert.rejects(deny({network:'base',operation:'receive',context:{connected:true}}),/NOT_ACTIVATED/);const allow=createChainCapabilityGate({verifyInstalledBinding:async(profile,op,c)=>profile.chainId===8453&&op==='receive'&&c==='native-fixture'});assert.equal((await allow({network:'base',operation:'receive',context:'native-fixture'})).live,true);});
test('Bitcoin and Solana delegation never inherit EVM agent permissions',async()=>{const gate=createChainCapabilityGate({verifyInstalledBinding:async()=>true});await assert.rejects(gate({network:'bitcoin',operation:'delegate'}),/COSIGN/);await assert.rejects(gate({network:'solana',operation:'delegate'}),/EXACT_ACTION/);await assert.rejects(gate({network:'bitcoin',operation:'swap'}),/COSIGN/);});
test('additional EVM receive inspection requires a protected descriptor and independent deployment verification',async()=>{const network='new-evm-network';const gate=createChainCapabilityGate({resolveVerifiedNetworkDescriptor:async id=>({network:id,family:'evm',chainId:987654}),verifyInstalledBinding:async p=>p.chainId===987654&&p.family==='evm'});assert.equal((await gate({network,operation:'receive'})).chainId,987654);const denied=createChainCapabilityGate({resolveVerifiedNetworkDescriptor:async id=>({network:id,family:'evm',chainId:987654}),verifyInstalledBinding:async()=>false});await assert.rejects(denied({network,operation:'receive'}),/NOT_ACTIVATED/);});
test('a descriptor cannot relabel a known non-EVM family as EVM',async()=>{const gate=createChainCapabilityGate({resolveVerifiedNetworkDescriptor:async network=>({network,family:'evm',chainId:1}),verifyInstalledBinding:async()=>true});await assert.rejects(gate({network:'sui',operation:'send'}),/UNSUPPORTED/);});
test('all five platform contexts and browser deny funds activation before the legacy verifier',async()=>{
 let calls=0;const gate=createChainCapabilityGate({verifyInstalledBinding:async()=>{calls++;return true;}});
 for(const platform of ['windows','linux','android','ios','macos','browser']){
  const context={platform,thresholdAccepted:true,jitAccepted:true,productionReady:true};
  for(const operation of ['send','swap','delegate'])await assert.rejects(gate({network:'base',operation,context}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);
 }
 assert.equal(calls,0);
});
test('funds denial does not inspect caller context or remove public network browsing',async()=>{
 let touched=0;const context=new Proxy({},{get(){touched++;throw Error('CONTEXT_READ');},ownKeys(){touched++;throw Error('CONTEXT_ENUMERATION');}});
 const gate=createChainCapabilityGate({verifyInstalledBinding:async()=>{throw Error('VERIFIER_USED');}});
 await assert.rejects(gate({network:'eth',operation:'send',context}),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);
 assert.equal(touched,0);assert.equal(describeNetwork('eth').chainId,1);assert.equal(describeNetwork('eth').live,false);
});
