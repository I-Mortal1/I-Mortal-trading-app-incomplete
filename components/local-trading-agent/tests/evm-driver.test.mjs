import test from 'node:test';import assert from 'node:assert/strict';import {Interface,AbiCoder,solidityPacked,keccak256} from 'ethers';import {ScopedEvmDriver} from '../src/evm-driver.mjs';
import {pinGateway} from '../src/pinned-gateway.mjs';
import {canonical,digest} from '../src/I_Mortal-public-canonical.mjs';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {UniswapSignedFinalityVerifier} from '../src/I_Mortal-uniswap-signed-finality-verifier.mjs';
import {encodeUniswapV3SingleHopQuote,decodeUniswapV3SingleHopQuote} from '../src/uniswap-v3-single-hop-quote.mjs';
const address=n=>'0x'+n.toString(16).padStart(40,'0'),now=1700000000;
test('Uniswap 2.1.2 validates the canonical hop floor before checking delegation', async () => {
 const c={exchangeId:'uniswap',routerVersion:'2.1.2',chainId:'1',wallet:address(1),router:address(2),
  tokenIn:address(3),tokenOut:address(4),fee:3000,walletCodeHash:keccak256('0x6001'),routerCodeHash:keccak256('0x6002'),
  quoter:address(5),quoterCodeHash:keccak256('0x6003')};
 let checks=0, networkChecks=0, quoterCode='0x6003';
 const driver=new ScopedEvmDriver({configuration:c,clock:()=>now,
  provider:{getNetwork:async()=>{networkChecks++;return {chainId:1n};},
   getCode:async a=>a===c.wallet?'0x6001':a===c.router?'0x6002':quoterCode},
  nativeWallet:{verifyDelegation:async()=>{checks++;return true;}}});
 const plan={exchangeId:c.exchangeId,chainId:c.chainId,wallet:c.wallet,to:c.router,
  tokenIn:c.tokenIn,tokenOut:c.tokenOut,value:'0',amountIn:'100',minimumOut:'90',deadline:now+60};
 const execute=new Interface(['function execute(bytes,bytes[],uint256) payable']);
 const fields=['address','uint256','uint256','bytes','bool'];
 const values=[c.wallet,100,90,solidityPacked(['address','uint24','address'],[c.tokenIn,c.fee,c.tokenOut]),true];
 const calldata=(types,args)=>execute.encodeFunctionData('execute',['0x00',[AbiCoder.defaultAbiCoder().encode(types,args)],plan.deadline]);
 const modern=[...fields,'uint256[]'];
 const floor=90n*10n**34n;
 const canonical=calldata(modern,[...values,[floor]]);
 for(const data of [calldata(fields,values),calldata(modern,[...values,[]]),
  calldata(modern,[...values,[floor-1n]]),canonical+'00']){
  assert.equal(await driver.validateSwap({...plan,data}),false);
 }
 assert.equal(checks,0);
 for(const routerVersion of [undefined,null,'2.0','2.1.1','future']){
  assert.equal(await driver.verifyBinding({...c,routerVersion}),false);
 }
 for(const change of [{router:address(5)},{routerCodeHash:keccak256('0x6003')},{routerCodeHash:undefined},
  {quoter:address(6)},{quoterCodeHash:keccak256('0x6004')},{quoterCodeHash:undefined},
  {tokenIn:c.tokenOut,tokenOut:c.tokenIn},{tokenIn:address(6)},{fee:500},{fee:'3000'}]){
  assert.equal(await driver.verifyBinding({...c,...change}),false);
 }
 assert.equal(networkChecks,0);
 assert.equal(await driver.validateSwap({...plan,data:canonical}),true);
 assert.equal(checks,1);
 assert.equal(networkChecks,1);
 quoterCode='0x6004';
 assert.equal(await driver.validateSwap({...plan,data:canonical}),false);
 assert.equal(checks,1);
});
test('Uniswap quote binding requires the exact provider and a Uniswap driver', async () => {
 const c={exchangeId:'uniswap',routerVersion:'2.0',chainId:'1',wallet:address(1),router:address(2),
  tokenIn:address(3),tokenOut:address(4),fee:3000,walletCodeHash:keccak256('0x6001'),
  routerCodeHash:keccak256('0x6002'),quoter:address(5),quoterCodeHash:keccak256('0x6003')};
 const calls=[];
 const provider={
  getNetwork:async()=>{calls.push('chain');return {chainId:1n};},
  getCode:async target=>{calls.push(target);return target===c.wallet?'0x6001':target===c.router?'0x6002':'0x6003';},
 };
 const nativeWallet={verifyDelegation:async()=>{calls.push('delegation');return true;}};
 const driver=new ScopedEvmDriver({configuration:c,provider,nativeWallet});
 const verify=ScopedEvmDriver.prototype.verifyUniswapQuoteBinding??ScopedEvmDriver.prototype.verifyBinding;
 const replacement={...provider};
 assert.equal(await Reflect.apply(verify,driver,[c,replacement]),false,'substituted quote provider must deny');
 const other=new ScopedEvmDriver({configuration:{...c,exchangeId:'curve'},provider,nativeWallet});
 assert.equal(await Reflect.apply(verify,other,[c,provider]),false);
 const substitute={verifyBinding:async()=>true,verifyUniswapQuoteBinding:async()=>true};
 assert.equal(await Reflect.apply(verify,substitute,[c,provider]),false);
 assert.deepEqual(calls,[]);
 Object.defineProperty(driver,'verifyBinding',{value:async()=>assert.fail('mutable method must remain unused')});
 assert.equal(await Reflect.apply(verify,driver,[c,provider]),true);
 assert.deepEqual(calls,['chain',c.wallet,c.router,c.quoter,'delegation']);
});
test('Uniswap quote binding stops at every in-flight boundary when the driver closes', async () => {
 const c={exchangeId:'uniswap',routerVersion:'2.0',chainId:'1',wallet:address(1),router:address(2),
  tokenIn:address(3),tokenOut:address(4),fee:3000,walletCodeHash:keccak256('0x6001'),
  routerCodeHash:keccak256('0x6002'),quoter:address(5),quoterCodeHash:keccak256('0x6003')};
 const sequence=['chain',c.wallet,c.router,c.quoter,'delegation'];
 for(const [index,stage] of sequence.entries()){
  const started=Promise.withResolvers(),pending=Promise.withResolvers(),calls=[];
  const at=async (name,result)=>{
   calls.push(name);
   if(name===stage){started.resolve();await pending.promise;}
   return result;
  };
  const provider={
   getNetwork:()=>at('chain',{chainId:1n}),
   getCode:target=>at(target,target===c.wallet?'0x6001':target===c.router?'0x6002':'0x6003'),
   destroy:()=>calls.push('destroy'),
  };
  const driver=new ScopedEvmDriver({configuration:c,provider,nativeWallet:{verifyDelegation:()=>at('delegation',true)}});
  const result=driver.verifyUniswapQuoteBinding(c,provider);
  await Promise.race([started.promise,result.then(()=>assert.fail('quote did not reach '+stage))]);
  await driver.close();
  pending.resolve();
  assert.equal(await result,false,'closed driver must withhold binding after '+stage);
  assert.deepEqual(calls,[...sequence.slice(0,index+1),'destroy']);
  assert.equal(await driver.verifyUniswapQuoteBinding(c,provider),false);
  assert.deepEqual(calls,[...sequence.slice(0,index+1),'destroy']);
 }
});
test('Uniswap binding rejects provider and delegation method changes during verification', async () => {
 const c={exchangeId:'uniswap',routerVersion:'2.0',chainId:'1',wallet:address(1),router:address(2),
  tokenIn:address(3),tokenOut:address(4),fee:3000,walletCodeHash:keccak256('0x6001'),
  routerCodeHash:keccak256('0x6002'),quoter:address(5),quoterCodeHash:keccak256('0x6003')};
 for(const change of ['provider-during-chain','wallet-during-chain','provider-during-delegation','provider-getter']){
  const entered=Promise.withResolvers(),release=Promise.withResolvers(),calls=[];
  let replacementCalls=0,hooks=0;
  const replacement=async()=>{replacementCalls++;return true;};
  const provider={
   async getNetwork(){
    calls.push('chain');
    if(change.endsWith('during-chain')){entered.resolve();await release.promise;}
    return {chainId:1n};
   },
   async getCode(target){calls.push(target);return target===c.wallet?'0x6001':target===c.router?'0x6002':'0x6003';},
  };
  const nativeWallet={
   async verifyDelegation(){
    calls.push('delegation');
    if(change==='provider-during-delegation'){entered.resolve();await release.promise;}
    return true;
   },
  };
  const driver=new ScopedEvmDriver({configuration:c,provider,nativeWallet});
  if(change==='provider-getter'){
   Object.defineProperty(provider,'getCode',{get:()=>{hooks++;return replacement;}});
   assert.equal(await driver.verifyUniswapQuoteBinding(c,provider),false);
   assert.deepEqual(calls,[]);
  }else{
   const result=driver.verifyUniswapQuoteBinding(c,provider);
   await Promise.race([entered.promise,result.then(()=>assert.fail('verification did not pause for '+change))]);
   if(change==='wallet-during-chain')nativeWallet.verifyDelegation=replacement;
   else provider.getCode=replacement;
   release.resolve();
   assert.equal(await result,false);
   assert.equal(replacementCalls,0,'replacement method must stay unused after '+change);
   assert.deepEqual(calls,change.endsWith('during-chain')?['chain']:['chain',c.wallet,c.router,c.quoter,'delegation']);
  }
  assert.equal(hooks,0);
 }
});
test('Uniswap verifies and quotes through the scoped driver at one canonical block hash', async () => {
 const c={exchangeId:'uniswap',routerVersion:'2.0',chainId:'1',wallet:address(1),router:address(2),
  tokenIn:address(3),tokenOut:address(4),fee:3000,walletCodeHash:keccak256('0x6001'),
  routerCodeHash:keccak256('0x6002'),quoter:address(5),quoterCodeHash:keccak256('0x6003')};
 const abi=new Interface(['function quoteExactInput(bytes,uint256) returns(uint256,uint160[],uint32[],uint256)']);
 const expectedCall={to:c.quoter,data:abi.encodeFunctionData('quoteExactInput',[
  solidityPacked(['address','uint24','address'],[c.tokenIn,c.fee,c.tokenOut]),100n,
 ])};
 const reply=abi.encodeFunctionResult('quoteExactInput',[90n,[2n**96n],[1n],1000n]);
 const blockHash='0x'+'b'.repeat(64),atBlock={blockHash,requireCanonical:true};
 const operationIds=new Set();
 for(const change of ['none','wrong-provider','changed-before-call','changed-during-call','closed-during-call',
  'changed-delegation-during-call','missing-anchor','invalid-anchor','noncanonical-code','noncanonical-quote',
  'missing-readback','changed-hash','changed-height','changed-method-during-readback',
  'wrong-chain-before','malformed-chain-before','wrong-chain-after','malformed-chain-after','changed-during-chain-readback',
  'missing-finality','aliased-provider-finality','aliased-wallet-finality','unrecognized-finality','denied-before-finality',
  'denied-after-finality','changed-during-finality','expired-during-finality-release','revoked-during-finality-release']){
  const entered=Promise.withResolvers(),release=Promise.withResolvers(),calls=[];
  let replacementCalls=0,observedBlock,chainReads=0;
  const replacement=async()=>{replacementCalls++;return reply;};
  const provider={
   async getNetwork(){assert.fail('quote must read chain ID through pinned RPC');},
   async send(method,params){
    if(method==='eth_chainId'){
     assert.deepEqual(params,[]);
     const first=++chainReads===1;
     calls.push(first?'chain':'chain-readback');
     if((first&&change==='changed-before-call')||(!first&&change==='changed-during-chain-readback')){
      entered.resolve();
      await release.promise;
     }
     if(change===(first?'wrong-chain-before':'wrong-chain-after'))return '0x2';
     if(change===(first?'malformed-chain-before':'malformed-chain-after'))return '0x01';
     return '0x1';
    }
    if(method==='eth_getBlockByNumber'){
     if(params[0]!=='finalized'){
      calls.push('readback');
      assert.deepEqual(params,['0x10',false]);
      if(change==='missing-readback')return null;
      if(change==='changed-method-during-readback'){entered.resolve();await release.promise;}
      return {hash:change==='changed-hash'?'0x'+'c'.repeat(64):blockHash,number:change==='changed-height'?'0x11':'0x10'};
     }
     calls.push('finalized');
     assert.deepEqual(params,['finalized',false]);
     if(change==='missing-anchor')return null;
     return {hash:change==='invalid-anchor'?'0x'+'0'.repeat(64):blockHash,number:'0x10'};
    }
    assert.deepEqual(params[1],atBlock);
    observedBlock??=params[1];
    assert.equal(params[1],observedBlock);
    if(method==='eth_getCode'){
     const [target]=params;
     calls.push(target);
     if(change==='noncanonical-code')throw Error('Block is no longer canonical');
     return target===c.wallet?'0x6001':target===c.router?'0x6002':'0x6003';
    }
    assert.equal(method,'eth_call');
    calls.push('quote');
    assert.ok(Object.isFrozen(params[0]));
    assert.deepEqual(params[0],expectedCall);
    if(change==='noncanonical-quote')throw Error('Block is no longer canonical');
    if(change.endsWith('during-call')){entered.resolve();await release.promise;}
    return reply;
   },
  };
  const nativeWallet={
   async verifyDelegation(){calls.push('delegation');return true;},
  };
  const proofs=[];
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  const enrollment={chainId:1,witnessId:'3'.repeat(64),enrollmentRevision:1,
   keyFingerprint:createHash('sha256').update(der).digest('hex')};
  const witness={
   async readSignedFinality(scope){
    calls.push('witness-'+scope.phase);
    assert.ok(Object.isFrozen(scope));
    const phase=proofs.length?'after':'before';
    assert.deepEqual(scope,{protocol:'imortal-uniswap-v3-quote-finality-v1',operationId:scope.operationId,
     chainId:1,blockNumber:'0x10',blockHash,requestDigest:digest(expectedCall),phase});
    assert.match(scope.operationId,/^[\da-f-]{36}$/);
    if(phase==='before'){
     assert.equal(operationIds.has(scope.operationId),false);
     operationIds.add(scope.operationId);
    }else assert.equal(scope.operationId,proofs[0].operationId);
    proofs.push(scope);
    if(change==='changed-during-finality'&&phase==='after'){entered.resolve();await release.promise;}
    const reply={queryDigest:digest(scope),issuedAt:100,expiresAt:phase==='before'?105:110,
     finalized:change!=='denied-'+phase+'-finality'};
    const statement={domain:'imortal-uniswap-v3-quote-finality-attestation-v1',enrollment,...reply};
    return {...reply,signature:sign(null,Buffer.from(canonical(statement)),privateKey).toString('hex')};
   },
  };
  let trustedTime=100,currentnessChecks=0;
  const finality=new UniswapSignedFinalityVerifier({...enrollment,publicKeyHex:der.subarray(-32).toString('hex')},
   witness,{readTrustedTime:()=>trustedTime,isWitnessKeyCurrent(){
    if(++currentnessChecks!==3)return true;
    if(change==='expired-during-finality-release')trustedTime=105;
    return change!=='revoked-during-finality-release';
   }});
  const finalityVerifier=change==='missing-finality'?null:change==='aliased-provider-finality'?provider:
   change==='aliased-wallet-finality'?nativeWallet:change==='unrecognized-finality'?{verifyFinalizedBlock:replacement}:finality;
  const driver=new ScopedEvmDriver({configuration:c,provider,nativeWallet,finalityVerifier});
  const invoke=async()=>{
   const activeProvider=change==='wrong-provider'?{...provider}:provider;
   const error='EVM_DEVICE_WALLET_BINDING_REQUIRED';
   const rpc=pinGateway(activeProvider,['send'],error);
   const request=Object.freeze({to:c.quoter,data:encodeUniswapV3SingleHopQuote(c,100n)});
   const scope=await driver.openUniswapQuoteBinding(c,activeProvider,request);
   if(!scope?.current())throw Error(error);
   const raw=await rpc.invoke('send','eth_call',[request,scope.atBlock]);
   rpc.current();
   if(!await scope.confirmBlock()||!scope.current())throw Error(error);
   assert.equal(await scope.confirmBlock(),false);
   return decodeUniswapV3SingleHopQuote(raw);
  };
  const fullSequence=['chain','finalized','witness-before',c.wallet,c.router,c.quoter,'delegation','quote'];
  const completed=[...fullSequence,'readback','chain-readback','witness-after'];
  if(change==='none'){
   assert.equal(await invoke(),90n);
   assert.deepEqual(calls,completed);
   assert.equal(currentnessChecks,4);
  }else if(['wrong-provider','missing-finality','aliased-provider-finality','aliased-wallet-finality','unrecognized-finality'].includes(change)){
   await assert.rejects(invoke(),/^Error: EVM_DEVICE_WALLET_BINDING_REQUIRED$/);
   assert.deepEqual(calls,[]);
  }else if(change.endsWith('-anchor')||change.startsWith('noncanonical-')){
   await assert.rejects(invoke(),change==='noncanonical-quote'?/Block is no longer canonical/:/^Error: EVM_DEVICE_WALLET_BINDING_REQUIRED$/);
   assert.deepEqual(calls,change.endsWith('-anchor')?fullSequence.slice(0,2):
    change==='noncanonical-code'?fullSequence.slice(0,4):fullSequence);
  }else if(change==='denied-before-finality'||change==='denied-after-finality'||change.endsWith('-finality-release')){
   await assert.rejects(invoke(),/^Error: EVM_DEVICE_WALLET_BINDING_REQUIRED$/);
   assert.deepEqual(calls,change==='denied-before-finality'?fullSequence.slice(0,3):completed);
   if(change.endsWith('-finality-release'))assert.equal(currentnessChecks,change.startsWith('expired')?4:3);
  }else if(['missing-readback','changed-hash','changed-height'].includes(change)){
   await assert.rejects(invoke(),/^Error: EVM_DEVICE_WALLET_BINDING_REQUIRED$/);
   assert.deepEqual(calls,[...fullSequence,'readback']);
  }else if(change.includes('-chain-')&&change!=='changed-during-chain-readback'){
   await assert.rejects(invoke(),/^Error: EVM_DEVICE_WALLET_BINDING_REQUIRED$/);
   assert.deepEqual(calls,change.endsWith('-before')?['chain']:[...fullSequence,'readback','chain-readback']);
  }else{
   const operation=invoke();
   const denied=assert.rejects(operation,/^Error: EVM_DEVICE_WALLET_BINDING_REQUIRED$/);
   await Promise.race([entered.promise,denied.then(()=>assert.fail('quote did not reach '+change))]);
   if(change==='closed-during-call')await driver.close();
   else if(change==='changed-delegation-during-call')nativeWallet.verifyDelegation=replacement;
   else if(change==='changed-during-finality')witness.readSignedFinality=replacement;
   else provider.send=replacement;
   release.resolve();
   await denied;
   assert.deepEqual(calls,change==='changed-before-call'?['chain']:
    change==='changed-method-during-readback'?[...fullSequence,'readback']:
     change==='changed-during-chain-readback'?[...fullSequence,'readback','chain-readback']:
      change==='changed-during-finality'?completed:fullSequence);
  }
  assert.equal(replacementCalls,0);
 }
});
test('Uniswap quote accepts only a canonical one-hop result inside the pool price limits',()=>{
 const abi=new Interface(['function quoteExactInput(bytes,uint256) returns(uint256,uint160[],uint32[],uint256)']);
 const encode=(amount,prices,ticks,gas)=>abi.encodeFunctionResult('quoteExactInput',[amount,prices,ticks,gas]);
 const low=4295128740n,high=1461446703485210103287273052203988822378723970341n;
 const valid=encode(90n,[low+1n],[0n],1000n);
 assert.equal(decodeUniswapV3SingleHopQuote(valid),90n);
 assert.equal(decodeUniswapV3SingleHopQuote(encode(90n,[high-1n],[1n],1000n)),90n);
 const invalid=[
  encode(90n,[low],[0n],1000n),encode(90n,[high],[0n],1000n),
  encode(90n,[low-1n],[0n],1000n),encode(90n,[high+1n],[0n],1000n),
  encode(0n,[low+1n],[0n],1000n),encode(1n<<255n,[low+1n],[0n],1000n),
  encode(90n,[low+1n],[0n],0n),encode(90n,[low+1n,low+2n],[],1000n),
  valid+'00',valid.slice(0,-2),
  valid.slice(0,130)+valid.slice(66,130)+valid.slice(194),
 ];
 for(const raw of invalid)assert.throws(()=>decodeUniswapV3SingleHopQuote(raw),/^Error: UNISWAP_QUOTE_RESULT_REJECTED$/);
 for(const input of [0n,-1n,1n<<255n,'1'])
  assert.throws(()=>encodeUniswapV3SingleHopQuote({tokenIn:address(1),tokenOut:address(2),fee:3000},input),
   /^Error: INVALID_BASE_UNIT_AMOUNT$/);
});
test('Uniswap 2.0 requires matching QuoterV2 identity before reading the chain', async () => {
 const c={exchangeId:'uniswap',routerVersion:'2.0',chainId:'1',wallet:address(1),router:address(2),
  tokenIn:address(3),tokenOut:address(4),fee:3000,walletCodeHash:keccak256('0x6001'),
  routerCodeHash:keccak256('0x6002'),quoter:address(5),quoterCodeHash:keccak256('0x6003')};
 const calls=[];
 let quoterCode='0x6003';
 const provider={
  getNetwork:async()=>{calls.push('chain');return {chainId:1n};},
  getCode:async target=>{
   calls.push(target);
   return target===c.wallet?'0x6001':target===c.router?'0x6002':quoterCode;
  },
 };
 const nativeWallet={verifyDelegation:async()=>{calls.push('delegation');return true;}};
 const driver=new ScopedEvmDriver({configuration:c,provider,nativeWallet});
 for(const change of [{quoter:undefined},{quoter:address(6)},{quoterCodeHash:undefined},
  {quoterCodeHash:keccak256('0x6004')}])
  assert.equal(await driver.verifyBinding({...c,...change}),false,'unbound Router 2.0 quoter must deny');
 const missing={...c,quoter:undefined,quoterCodeHash:undefined};
 const legacy=new ScopedEvmDriver({configuration:missing,provider,nativeWallet});
 assert.equal(await legacy.verifyBinding(missing),false);
 const era={...c,chainId:'324'};
 const eraDriver=new ScopedEvmDriver({configuration:era,provider,nativeWallet});
 assert.equal(await eraDriver.verifyBinding(era),false);
 assert.deepEqual(calls,[]);
 assert.equal(await driver.verifyBinding(c),true);
 assert.deepEqual(calls.splice(0),['chain',c.wallet,c.router,c.quoter,'delegation']);
 quoterCode='0x6004';
 assert.equal(await driver.verifyBinding(c),false);
 assert.deepEqual(calls,['chain',c.wallet,c.router,c.quoter]);
});
for(const exchangeId of ['uniswap','pancakeswap','aerodrome','curve'])test(exchangeId+' verifies exact calldata and on-chain binding before native submission',async()=>{
const c={exchangeId,chainId:'1',wallet:address(1),router:address(2),tokenIn:address(3),tokenOut:address(4),factory:address(5),stable:false,fee:3000,indexIn:0,indexOut:1,walletCodeHash:keccak256('0x6001'),routerCodeHash:keccak256('0x6002')};let submits=0;
if(exchangeId==='uniswap')Object.assign(c,{routerVersion:'2.0',quoter:address(6),quoterCodeHash:keccak256('0x6003')});
const driver=new ScopedEvmDriver({configuration:c,provider:{getNetwork:async()=>({chainId:1n}),getCode:async a=>a===c.wallet?'0x6001':a===c.router?'0x6002':'0x6003'},nativeWallet:{verifyWalletGasPlan:async(_scope,reservation)=>reservation.reservationRef==='a'.repeat(64),verifyDelegation:async()=>true,executeDelegatedSwap:async()=>{submits++;return{hash:'test'};}},clock:()=>now});
if(exchangeId==='uniswap')assert.equal(await driver.verifyBinding({...c,routerVersion:undefined}),false);
let data;if(exchangeId==='uniswap')data=new Interface(['function execute(bytes commands,bytes[] inputs,uint256 deadline) payable']).encodeFunctionData('execute',['0x00',[AbiCoder.defaultAbiCoder().encode(['address','uint256','uint256','bytes','bool'],[c.wallet,100,90,solidityPacked(['address','uint24','address'],[c.tokenIn,c.fee,c.tokenOut]),true])],now+60]);
if(exchangeId==='pancakeswap')data=new Interface(['function swapExactTokensForTokens(uint256,uint256,address[],address,uint256) returns (uint256[])']).encodeFunctionData('swapExactTokensForTokens',[100,90,[c.tokenIn,c.tokenOut],c.wallet,now+60]);
if(exchangeId==='aerodrome')data=new Interface(['function swapExactTokensForTokens(uint256,uint256,(address from,address to,bool stable,address factory)[],address,uint256) returns (uint256[])']).encodeFunctionData('swapExactTokensForTokens',[100,90,[[c.tokenIn,c.tokenOut,false,c.factory]],c.wallet,now+60]);
if(exchangeId==='curve')data=new Interface(['function exchange(int128,int128,uint256,uint256,address) returns (uint256)']).encodeFunctionData('exchange',[0,1,100,90,c.wallet]);
const plan={exchangeId,chainId:'1',wallet:c.wallet,to:c.router,tokenIn:c.tokenIn,tokenOut:c.tokenOut,value:'0',amountIn:'100',minimumOut:'90',deadline:now+60,data};assert.equal(await driver.validateSwap(plan),true);for(const change of [{to:address(6)},{wallet:address(6)},{value:'1'},{minimumOut:'89'},{amountIn:'101'},{data:'0xdeadbeef'},{chainId:'2'},{deadline:now-1}])assert.equal(await driver.validateSwap({...plan,...change}),false);
const grant={exchangeId,wallet:c.wallet,chainId:'1',tokenIn:c.tokenIn,tokenOut:c.tokenOut,maxInputUnits:'100',maxSlippageBps:50},intent={amountIn:'100',deadline:now+60,slippageBps:50};const authorization={grant,intent},reservation={protocol:'imortal-wallet-gas-reserved-v1',feeMarkupUnits:'0',reservationRef:'a'.repeat(64)},scope={wallet:c.wallet,venue:exchangeId,network:'1',payer:'user-wallet',feeMarkupUnits:'0',plan,authorization};await assert.rejects(driver.submitThroughWallet(plan,authorization),/PREPARED_SWAP_BUNDLE_REQUIRED/);await assert.rejects(driver.submitThroughWallet(plan,authorization,reservation,scope),/PREPARED_SWAP_BUNDLE_REQUIRED/);assert.equal(submits,0);await assert.rejects(driver.prepareSwapBundle(plan,authorization),/^Error: TEE_PROTECTED_EXECUTION_REQUIRED$/);
});
