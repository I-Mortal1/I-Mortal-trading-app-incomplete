// Offline only. Preserve public properties/imports/protocols and CSP compatibility.
import JavaScriptObfuscator from 'javascript-obfuscator';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {normalizeReceiverMetadataSyntax} from './receiver-metadata-syntax.mjs';
const require=createRequire(import.meta.url);
export const obfuscatorVersion=require('javascript-obfuscator/package.json').version;
export function obfuscateJavaScript(code,identity){
 if(obfuscatorVersion!=='5.9.0')throw Error('PINNED_OBFUSCATOR_REQUIRED');
 const seed=createHash('sha256').update(identity).update(code).digest().readUInt32BE(0)||1;
 const output=JavaScriptObfuscator.obfuscate(code,{
  seed,target:'browser-no-eval',compact:true,identifierNamesGenerator:'hexadecimal',
  renameGlobals:false,renameProperties:false,ignoreImports:true,
  controlFlowFlattening:false,deadCodeInjection:false,debugProtection:false,
  debugProtectionInterval:0,selfDefending:false,disableConsoleOutput:false,
  stringArray:false,splitStrings:false,unicodeEscapeSequence:false,
  numbersToExpressions:false,simplify:false,transformObjectKeys:false,
  sourceMap:false,log:false
 }).getObfuscatedCode();
 // Preserve the strict receiver auditor's direct-access contract. Unknown or
 // dynamic process properties remain unchanged and are still rejected there.
 return ['model-completion-ledger.mjs','windows-private-store.mjs','private-store-parent-preflight.mjs'].some(name=>identity==='components/local-trading-agent/src/'+name)
  ?normalizeReceiverMetadataSyntax(output):output;
}
