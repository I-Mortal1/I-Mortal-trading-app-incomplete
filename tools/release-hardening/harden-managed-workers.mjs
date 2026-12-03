// Build-only transformation of the fixed-scope Google operator module.
import JavaScriptObfuscator from 'javascript-obfuscator';
import {createRequire} from 'node:module';
import {readFile,mkdir,writeFile,realpath,lstat} from 'node:fs/promises';
import {resolve,dirname,join,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {assertNoEmbeddedPrivateMaterial} from './embedded-private-material.mjs';
const require=createRequire(import.meta.url);
const expectedExports=['scope','google','creationCommands','inspect','verifyTemplate','verifyGroup','verify','apply','preparePagination','main'];
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
export async function build(root,output){
 throw Error('I_Mortal_PREBUILD_SECURITY_DENIED');
 if(!isAbsolute(root)||resolve(root)!==root||await realpath(root)!==root||!isAbsolute(output)||resolve(output)!==output||await realpath(dirname(output))!==dirname(output))throw Error('CANONICAL_BUILD_PATHS_REQUIRED');
 const input=join(root,'deployment/scale/managed-workers.mjs');
 const stat=await lstat(input);if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1||stat.size>128*1024)throw Error('REGULAR_BOUNDED_OPERATOR_SOURCE_REQUIRED');
 const raw=await readFile(input);assertNoEmbeddedPrivateMaterial(raw);
 const version=require('javascript-obfuscator/package.json').version;
 if(version!=='5.9.0')throw Error('PINNED_OBFUSCATOR_REQUIRED');
 const seed=createHash('sha256').update('imortal-managed-workers-node-v1').update(raw).digest().readUInt32BE(0)||1;
 const transformed=JavaScriptObfuscator.obfuscate(raw.toString('utf8'),{
  seed,target:'node',compact:true,identifierNamesGenerator:'hexadecimal',renameGlobals:true,renameProperties:false,
  reservedNames:expectedExports.map(x=>'^'+x+'$'),ignoreImports:true,sourceMap:false,
  controlFlowFlattening:false,deadCodeInjection:false,debugProtection:false,debugProtectionInterval:0,
  selfDefending:false,disableConsoleOutput:false,stringArray:false,splitStrings:false,unicodeEscapeSequence:false,
  numbersToExpressions:false,simplify:false,transformObjectKeys:false,log:false
 }).getObfuscatedCode();
 if(/\beval\s*\(|\bnew\s+Function\s*\(/.test(transformed)||transformed.includes('sourceMappingURL'))throw Error('DYNAMIC_CODE_OR_SOURCE_MAP_DENIED');
 if(transformed.includes('function createJournal(')||transformed.includes('function readTemplate('))throw Error('PRIVATE_HELPER_RENAMING_REQUIRED');
 assertNoEmbeddedPrivateMaterial(Buffer.from(transformed));
 if(sha(await readFile(input))!==sha(raw))throw Error('SOURCE_CHANGED_DURING_TRANSFORM');
 await mkdir(output,{mode:0o700});
 const inventory={scope:'unsigned-obfuscated-operator-candidate-not-attestation',tool:'javascript-obfuscator '+version,
  input:'deployment/scale/managed-workers.mjs',source_sha256:sha(raw),artifact:'managed-workers.mjs',candidate_sha256:sha(transformed),
  exported_api_preserved:expectedExports,private_module_and_local_identifiers_transformed:true,protocol_and_property_names_preserved:true,
  source_maps_distributed:false,credentials_embedded:false,transformed_tests_passed:false,
  hardware_attestation_verified:false,release_approved:false,production_ready:false,live_signing_enabled:false};
 await writeFile(join(output,'managed-workers.mjs'),transformed,{flag:'wx',mode:0o600});
 await writeFile(join(output,'inventory.json'),JSON.stringify(inventory,null,2)+'\n',{flag:'wx',mode:0o600});
 return inventory;
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const args=process.argv.slice(2);
 if(args.length!==2)throw Error('SOURCE_ROOT_AND_FRESH_OUTPUT_REQUIRED');
 build(...args).then(result=>console.log(JSON.stringify(result))).catch(()=>{console.error('OPERATOR_HARDENING_FAILED; candidate unapproved.');process.exitCode=1;});
}
