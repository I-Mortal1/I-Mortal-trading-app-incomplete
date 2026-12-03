import assert from 'node:assert/strict';
import {copyFile,mkdir,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {test} from 'node:test';
import {brokerImporters,relocateBrokerImport} from '../I_Mortal-broker-import-relocation.mjs';

const project=new URL('../../../',import.meta.url);
const brokerSource='components/local-trading-agent/src/';

test('requires one exact import statement for each known importer',async()=>{
 for(const importer of brokerImporters){
  const source=await readFile(new URL('components/local-trading-agent/'+importer,project),'utf8');
  const statement=source.split(/\r?\n/).find(line=>line.startsWith('import ')&&line.includes("'../../"));
  assert.ok(statement);
  for(const changed of [source.replace(statement,''),source+'\n'+statement,source.replace(statement,'// '+statement)])
   assert.throws(()=>relocateBrokerImport(importer,changed),{message:'BROKER_DEPENDENCY_IMPORT_MISMATCH'});
  const relocated=relocateBrokerImport(importer,source);
  assert.ok(relocated.includes("from './dependencies/"));
  assert.equal(relocateBrokerImport('src/unrelated.mjs',source),source);
 }
});

test('relocated imports load from a broker-only tree with one SDK location',async()=>{
 const stage=await mkdtemp(join(tmpdir(),'imortal-broker-imports-'));
 try{
  const dest=join(stage,'src');
  const dependencies=join(dest,'dependencies');
  const sdk=join(stage,'node_modules','ethers');
  await mkdir(dependencies,{recursive:true});
  await mkdir(sdk,{recursive:true});
  for(const name of ['index.mjs','package.json']){
   await copyFile(new URL('components/local-trading-agent/node_modules/ethers/'+name,project),join(sdk,name));
  }
  for(const name of ['dex-session-deployment.mjs','dex-session.mjs','eravm-code-review.mjs'])
   await copyFile(new URL('components/wallet-contracts/custody/'+name,project),join(dependencies,name));
  await copyFile(new URL('components/exchange-cli-tools/tool-pins.json',project),join(dependencies,'tool-pins.json'));
  await copyFile(new URL(brokerSource+'I_Mortal-provider-transport.mjs',project),join(dest,'I_Mortal-provider-transport.mjs'));
  for(const importer of brokerImporters){
   const source=await readFile(new URL('components/local-trading-agent/'+importer,project),'utf8');
   await writeFile(join(stage,importer),relocateBrokerImport(importer,source),{flag:'wx'});
  }
  const session=await import(pathToFileURL(join(dest,'session-swap-preflight.mjs')));
  const cli=await import(pathToFileURL(join(dest,'official-cli-market.mjs')));
  assert.deepEqual(cli.publicTickerArguments('binance','ETH/USD'),['spot','ticker-price','--symbol','ETHUSD']);
  await assert.rejects(session.inspectConfiguredSession({configuration:{}}),{message:'SWAP_CONFIGURATION_MISMATCH'});
  const market=new cli.OfficialCliMarketData({toolsRoot:stage,authorizeSession:()=>assert.fail('authorization invoked'),
   run:()=>assert.fail('CLI invoked')});
  await assert.rejects(market.ticker(null,'binance','ETH/USD'),{message:'TEE_PROTECTED_EGRESS_REQUIRED'});
 }finally{
  await rm(stage,{recursive:true,force:true});
 }
});
