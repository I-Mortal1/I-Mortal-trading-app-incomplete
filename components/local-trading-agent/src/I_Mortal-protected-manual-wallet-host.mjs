// Local host candidate. The launcher must independently admit these authorities
// and the native storage channel before selecting this composition.
import {historyStorageNativePorts} from './I_Mortal-history-storage-native-ports.mjs';
import {ProtectedHistoryStorageAdapter} from './I_Mortal-history-page-storage-adapter.mjs';
import {snapshotManualExecutorOptions} from './I_Mortal-manual-executor-options.mjs';
import {ProtectedManualSettlementTargetResolver} from './I_Mortal-manual-settlement-target.mjs';
import {ProtectedManualSignedHistoryAdmission} from './I_Mortal-manual-signed-history-admission.mjs';
import {ProtectedManualSignedHistoryPageResolver} from './I_Mortal-manual-signed-history-page.mjs';
import {ProtectedHistoryPageRollover} from './I_Mortal-protected-history-rollover.mjs';
import {ProtectedManualSettlementHistoryWriter} from './I_Mortal-protected-manual-settlement-writer.mjs';
import {ProtectedManualSignedHistoryWriter} from './I_Mortal-protected-manual-signed-history.mjs';
import {createNativeWalletExecutor} from './native-wallet-executor.mjs';
import {pinGateway} from './pinned-gateway.mjs';
import {I_MortalBoundedOperation} from './bounded-operation.mjs';
import {types} from 'node:util';

const code='PROTECTED_MANUAL_WALLET_HOST_REQUIRED';

export async function createProtectedManualWalletHost(configuration){
 const operation=new I_MortalBoundedOperation();
 try{
  if(!configuration||typeof configuration!=='object'||types.isProxy(configuration)||
     ![Object.prototype,null].includes(Object.getPrototypeOf(configuration)))throw Error(code);
  const fields=Object.getOwnPropertyDescriptors(configuration);
  const names=['executorOptions','historyAuthority','historyTransport','storageAuthority'];
  if(Reflect.ownKeys(fields).length!==names.length||names.some(name=>!fields[name]?.enumerable||
     !Object.hasOwn(fields[name],'value')))throw Error(code);
  const {executorOptions,historyTransport,storageAuthority,historyAuthority}=Object.fromEntries(
   names.map(name=>[name,fields[name].value]),
  );
  const options=snapshotManualExecutorOptions(executorOptions),{journal}=options;
  if(['settlementHistory','signedHistoryAdmission','signedHistoryPublication','reconciliationAuthority'].some(name=>Object.hasOwn(options,name)))
   throw Error(code);
  const history=await operation.wait(()=>createProtectedManualWalletHistory({journal,historyTransport,storageAuthority,historyAuthority}));
  operation.assertCurrent();
  return createNativeWalletExecutor({...options,...history.value});
 }catch{throw Error(code);}
 finally{operation.retire();}
}

export async function createProtectedManualWalletHistory({journal,historyTransport,storageAuthority,historyAuthority}){
 const operation=new I_MortalBoundedOperation();
 try{
  if(new Set([journal,historyTransport,storageAuthority,historyAuthority]).size!==4)throw Error(code);
  const journalPort=pinGateway(journal,['settlementTargets'],code);
  const {value:mapping}=await operation.wait(()=>journalPort.invoke('settlementTargets'));
  const reader=Object.getOwnPropertyDescriptor(mapping,'reader')?.value;
  const storage=new ProtectedHistoryStorageAdapter({
   authority:storageAuthority,...historyStorageNativePorts(historyTransport),
  }).ports();
  const rollover=new ProtectedHistoryPageRollover({authority:historyAuthority,...storage});
  const page=new ProtectedManualSignedHistoryPageResolver({authority:historyAuthority,mapping:reader,rollover,...storage});
  const signed=new ProtectedManualSignedHistoryWriter({authority:historyAuthority,mapping,...storage});
  const targets=new ProtectedManualSettlementTargetResolver({authority:historyAuthority,registry:reader,journal});
  const reconciliation=pinGateway(historyAuthority,['requireReconciliationCurrent'],code);
  const capabilities=Object.freeze({
   signedHistoryPublication:Object.freeze({
    resolveSignedHistoryPage:page.resolveSignedHistoryPage.bind(page),
    recordSignedHistory:signed.recordSignedHistory.bind(signed),
   }),
   signedHistoryAdmission:new ProtectedManualSignedHistoryAdmission({mapping:reader,...storage}),
   settlementHistory:new ProtectedManualSettlementHistoryWriter({authority:historyAuthority,targets,...storage}),
   reconciliationAuthority:Object.freeze({
    requireReconciliationCurrent:(owner,binding)=>reconciliation.invoke('requireReconciliationCurrent',owner,binding),
   }),
  });
  journalPort.current();
  operation.assertCurrent();
  return capabilities;
 }catch{throw Error(code);}
 finally{operation.retire();}
}
