import {createHash} from 'node:crypto';
import {requireAcceptedExchangeEgress} from './I_Mortal-provider-transport.mjs';
import {isAbsolute,join,resolve} from 'node:path';
import {mkdir,readFile,lstat,realpath} from 'node:fs/promises';
const decimal=value=>typeof value==='string'&&/^(?:0|[1-9]\d{0,8})(?:\.\d{1,12})?$/.test(value)&&/[1-9]/.test(value);
export function requirePaperCliSessionIdentity(caller) {
 const identity = [caller?.accountId, caller?.agentId, caller?.ownerDeviceId, caller?.sessionId];
 if (caller?.deviceAuthenticated !== true ||
     identity.some(value => typeof value !== 'string' || value.length < 1 || value.length > 256))
  throw Error('VERIFIED_NATIVE_SESSION_REQUIRED');
 return identity;
}
const pair=value=>{if(typeof value!=='string'||!/^[A-Z0-9]{2,15}\/[A-Z0-9]{2,15}$/.test(value))throw Error('INVALID_KRAKEN_PAPER_PAIR');return value;};
// Local/native process only. There is deliberately no generic command method,
// live mode, funding access, authentication command or unrestricted MCP process.
export class KrakenCliPaperConnector {
 #binary;#digest;#root;#authorize;#run;#verifyWindowsPrivateDirectory;#queue=Promise.resolve();
 constructor({binaryPath,binarySha256,stateRoot,authorizeSession,run,verifyWindowsPrivateDirectory}){
  if(!isAbsolute(binaryPath??'')||resolve(binaryPath)!==binaryPath||!isAbsolute(stateRoot??'')||resolve(stateRoot)!==stateRoot||/(?:^|[\\/])(?:wwwroot|public|node_modules|\.git)(?:[\\/]|$)/i.test(stateRoot)||! /^[a-f0-9]{64}$/.test(binarySha256??'')||typeof authorizeSession!=='function')throw Error('KRAKEN_CLI_HOST_CONFIGURATION_REQUIRED');
  // Trusted native composition only, never a browser/model-supplied approval.
  if(process.platform==='win32'&&typeof verifyWindowsPrivateDirectory!=='function')throw Error('PRIVATE_PAPER_WINDOWS_ACL_REQUIRED');
  this.#binary=binaryPath;this.#digest=binarySha256;this.#root=stateRoot;this.#authorize=authorizeSession;this.#run=run;this.#verifyWindowsPrivateDirectory=verifyWindowsPrivateDirectory;
 }
 async #invoke(session,args,requiresPaper=true,openIfMissing=false){
  requireAcceptedExchangeEgress();
  const operation=this.#queue.then(async()=>{
   const caller=await this.#authorize(session);
   const sessionFields = requirePaperCliSessionIdentity(caller);
   // Synthetic runners remain test seams, never proof of an isolated production executor.
   if(typeof this.#run!=='function')throw Error('ISOLATED_CLI_EXECUTOR_REQUIRED');
   const identity=sessionFields.slice(0,3);
   const sessionIdentity=JSON.stringify(sessionFields);
   const info=await lstat(this.#binary);if(!info.isFile()||info.isSymbolicLink()||await realpath(this.#binary)!==this.#binary)throw Error('UNVERIFIED_KRAKEN_CLI_BINARY');
   if(createHash('sha256').update(await readFile(this.#binary)).digest('hex')!==this.#digest)throw Error('UNVERIFIED_KRAKEN_CLI_BINARY');
   const scope=createHash('sha256').update(JSON.stringify(identity)).digest('hex'),root=join(this.#root,scope);
   await mkdir(this.#root,{recursive:true,mode:0o700});
   for(const dir of [this.#root,root,...['config','data','cache'].map(name=>join(root,name))]){
    await mkdir(dir,{recursive:true,mode:0o700});const state=await lstat(dir);
    if(!state.isDirectory()||state.isSymbolicLink()||await realpath(dir)!==dir||process.platform!=='win32'&&((state.mode&0o077)!==0||state.uid!==process.getuid()))throw Error('PRIVATE_PAPER_STATE_DIRECTORY_REQUIRED');
    if(process.platform==='win32'){
     try{if(this.#verifyWindowsPrivateDirectory(dir)!==true)throw Error();}
     catch{throw Error('PRIVATE_PAPER_STATE_DIRECTORY_REQUIRED');}
    }
   }
   const fresh=await this.#authorize(session);
   if(JSON.stringify(requirePaperCliSessionIdentity(fresh))!==sessionIdentity)throw Error('VERIFIED_NATIVE_SESSION_REQUIRED');
   // Fresh environment: do not inherit API keys, proxy/endpoint overrides,
   // loader options or a user's Kraken config from the parent process.
   const env={PATH:'/usr/bin:/bin',HOME:root,USERPROFILE:root,LANG:'C.UTF-8',XDG_CONFIG_HOME:join(root,'config'),XDG_DATA_HOME:join(root,'data'),XDG_CACHE_HOME:join(root,'cache'),KRAKEN_WORKSPACE:'imortal-paper',KRAKEN_SPOT_URL:'https://api.kraken.com'};
   let command=args;
   if(openIfMissing){
    const workspace=join(root,'config','kraken','workspaces','imortal-paper');
    try{
     const contract=join(workspace,'workspace.json'),meta=await lstat(contract);
     if(!meta.isFile()||meta.isSymbolicLink())throw Error('INVALID_PAPER_WORKSPACE');
     const value=JSON.parse(await readFile(contract,'utf8'));
     if(value.mode!=='paper'||value.name!=='imortal-paper'||value.currency!=='USD')throw Error('INVALID_PAPER_WORKSPACE');
    }catch(error){
     if(error.code!=='ENOENT')throw Error('INVALID_PAPER_WORKSPACE');
     // Never reinitialize an existing partial or corrupt workspace.
     try{await lstat(workspace);throw Error('INVALID_PAPER_WORKSPACE');}catch(check){if(check.code!=='ENOENT')throw check;}
     command=['paper','init','--balance','10000','--currency','USD'];
    }
   }
   let output;
   try{output=await this.#run(this.#binary,[...command,'-o','json'],{cwd:root,env,shell:false,timeout:20000,maxBuffer:2*1024*1024,windowsHide:true});}
   catch{throw Error('KRAKEN_CLI_COMMAND_FAILED_NO_AUTOMATIC_RETRY');}
   // The child may already have changed paper state. Withhold its output after
   // revocation/identity rotation and never automatically repeat the command.
   const completed=await this.#authorize(session);
   if(JSON.stringify(requirePaperCliSessionIdentity(completed))!==sessionIdentity)throw Error('VERIFIED_NATIVE_SESSION_REQUIRED');
   let result;try{result=JSON.parse(output.stdout);}catch{throw Error('INVALID_KRAKEN_CLI_RESPONSE');}
   if(!result||typeof result!=='object'||result.error)throw Error('KRAKEN_CLI_COMMAND_FAILED_NO_AUTOMATIC_RETRY');
   if(requiresPaper&&result.mode!=='paper')throw Error('KRAKEN_CLI_PAPER_MODE_NOT_CONFIRMED');
   return result;
  });
  this.#queue=operation.catch(()=>{});return operation;
 }
 ticker(session,market){return this.#invoke(session,['ticker',pair(market)],false);}
 initialize(session,{capital='10000',currency='USD'}={}){
  if(!decimal(capital)||Number(capital)>1000000||!['USD','EUR','GBP'].includes(currency))throw Error('INVALID_PAPER_CAPITAL');
  return this.#invoke(session,['paper','init','--balance',capital,'--currency',currency]);
 }
 open(session){return this.#invoke(session,['paper','balance'],true,true);}
 status(session){return this.#invoke(session,['paper','status']);}
 history(session){return this.#invoke(session,['paper','history']);}
 balance(session){return this.#invoke(session,['paper','balance']);}
 orders(session){return this.#invoke(session,['paper','orders']);}
 order(session,{market,side,quantity,type='limit',price}){
  if(!['buy','sell'].includes(side)||!['limit','market'].includes(type)||!decimal(quantity)||type==='limit'&&!decimal(price)||type==='market'&&price!==undefined)throw Error('INVALID_PAPER_ORDER');
  const args=['paper',side,pair(market),quantity,'--type',type];if(type==='limit')args.push('--price',price);
  return this.#invoke(session,args);
 }
}
