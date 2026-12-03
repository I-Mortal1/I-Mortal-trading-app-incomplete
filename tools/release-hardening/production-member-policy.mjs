import {types as diagnosticTypes} from 'node:util';
// I_Mortal production-only diagnostic path exclusion. No file/content access.
export function assertProductionMemberName(name){
 if(typeof name!=='string'||name.length<1||name.length>4096||name.startsWith('/')
    ||name.includes('\\')||/[\p{Cc}\p{Cf}\p{Cs}]/u.test(name)||Buffer.byteLength(name,'utf8')>4096)throw Error('PRODUCTION_MEMBER_PATH_REQUIRED');
 const parts=name.split('/');
 if(parts.some(p=>p===''||p==='.'||p==='..'||/[ .]$/.test(p)))throw Error('PRODUCTION_MEMBER_PATH_REQUIRED');
 const folded=parts.map(p=>p.normalize('NFKC').toLowerCase());
 if(Buffer.byteLength(folded.join('/'),'utf8')>4096)throw Error('PRODUCTION_MEMBER_PATH_REQUIRED');
 if(folded.some(p=>p===''||p==='.'||p==='..'||/[ .]$/.test(p)||/[\\/:<>"|?*]/.test(p)))throw Error('PRODUCTION_MEMBER_PATH_REQUIRED');
 // Reject Windows device aliases on every packaging host, including extensions.
 const devices=new Set(['con','prn','aux','nul','conin$','conout$',...Array.from({length:9},(_,i)=>'com'+(i+1)),...Array.from({length:9},(_,i)=>'lpt'+(i+1))]);
 if(folded.some(p=>devices.has(p.split('.',1)[0].replace(/ +$/,''))))throw Error('PRODUCTION_MEMBER_PATH_REQUIRED');
 const forbidden=new Set(['test','tests','fixtures','diagnostic','diagnostics','operator-tools','recipient-proof-tests','root-bridge-tests','__pycache__','artifacts','i_mortal-production-admission-candidates','i_mortal-journal-checkpoint-candidate']);
 const filename=folded.at(-1);
 if(["i_mortaltaskterminalfixture", "i_mortalpublictaskwalletfixture", "i_mortalpublicwalletfixture"].some(stem=>filename.includes(stem)))throw Error('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE');
 if(folded.includes('i_mortal-incident-recovery')||['i_mortal-incident-recovery-','i_mortal_incident_recovery_','i_mortalincidentrecovery','imortalincidentrecovery'].some(stem=>filename.startsWith(stem)))throw Error('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE');
 if(folded.includes('i_mortal-protected-private-storage')||['i_mortal-protected-storage-','i_mortal_protected_storage_','imortalprotectedstorage'].some(stem=>filename.startsWith(stem)))throw Error('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE');
 // Unaccepted modules remain forbidden after directory flattening.
 const unselected=["operator_origin_binding", "i_mortal-operator-instruction-origin", "supervisor_request_endpoint", "supervisor_public_request_sender", "supervisor_child_lifecycle", "supervisor_pipe_binding", "supervisor_market_gate", "supervisor_event_loop", "supervisor_public_response_reader", "market_request_frame", "i_mortal_clock_checkpoint_transition", "i_mortal_clock_pending_binding", "i_mortal_clock_pending_sql_adapter", "i_mortal_clock_request_binding", "i_mortal_clock_retirement_binding", "i_mortal_clock_retirement_channel_adapter", "i_mortal_clock_retirement_channel_receiver", "i_mortal_clock_retirement_channel_wire", "i_mortal_clock_retirement_client", "i_mortal_clock_retirement_receiver", "i_mortal_clock_retirement_sql_adapter", "i_mortal_clock_retirement_wire", "i_mortalclockretirementchannelclient"];
 unselected.push('receiver_guardian_deadline');
 unselected.push('guardian_kernel_fixture','registry_adapter_acceptance','registry_adapter_fixture');
 unselected.push("adapter_vectors", "registry_signed_flow_fixture", "registry_ipc_fixture", "execution_registry_exec_fixture", "execution_registry_alias_fixture", "provider_exec_fixture", "provider_exec_group_fixture", "provider_bridge_fixture", "protected_worker_fixture", "provider_sign_fixture", "worker_fixture");
 unselected.push('i_mortal_signing_participant_binding');
 unselected.push('pilot_release_intent','pilot_release_signatures');
 unselected.push('i_mortal-unqualified-test-entrypoint');
 unselected.push('repository_verifier_status');
 unselected.push('repository_packages');
 unselected.push('i_mortal_repository_staging');
 unselected.push("repository_metadata","repository_freshness","repository_index","repository_verifier_output","repository_verifier_pump","repository_sealed_payload","repository_payload_handoff","i_mortal_linux_verifier_owner","i_mortal_linux_verifier_transfer","i_mortal_linux_verifier_prepare","i_mortal_linux_verifier_cgroup_probe");
 unselected.push('workload_public_result','i_mortalpublicworkloadresult','analysis_conversation_frame',
  'direct_conversation_node_entry','direct-conversation-node-entry','analysis_inspection_packet',
  'replay-exec-seal-review-only','staged-replay-store.a',
  'launcher_conversation_completed_fixture','launcher_conversation_completed_collect',
  'launcher_conversation_completed_binding','launcher_conversation_completed_run',
  'launcher_conversation_completed_root_runner','conversation-completed-fixture',
  'conversation-completed-runner-pins',
  'conversation_entry_arguments','conversation_entry_descriptors',
  'i_mortal-public-workload-result','i_mortal-workload-attachment-native',
  'publicworkloadresultcodec','publicworkloadresult',
  'publicresultinstrumentation','publicresulttests','i_mortalpublicresultdiagnostic');
 unselected.push('i_mortal_taskscopecandidate');
 unselected.push('i_mortal_taskstatecandidate');
 if(filename.startsWith('launcher_conversation_completed_bridge_')
    ||filename.startsWith('conversation-completed-bridge-'))throw Error('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE');
 if(['i_mortal_taskscopecandidate','i_mortal_taskstatecandidate','i_mortal-recovery-native-transport'].some(stem=>filename.includes(stem)))throw Error('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE');
 if(unselected.some(stem=>filename===stem||filename.startsWith(stem+'.')))throw Error('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE');
 if(folded.some(p=>forbidden.has(p)||p.endsWith('-tests'))||filename.startsWith('test_')
    ||filename.includes('.tests.')||['.test.js','.test.mjs','.spec.js','.spec.mjs','_test.go'].some(s=>filename.endsWith(s))
    ||filename.includes('_operator_probe.')
    ||['diagnostic.dll','diagnostic.exe'].some(s=>filename.endsWith(s))
    ||new Set(['testhost.dll','testhost.exe','envelopechecks.kt','supervised_principal_fixture.py','run-after-approval.py','check-preparation.py','fixture.py','fixture.mjs','prior-base.mjs','prior-action.mjs','prior-internal.mjs','prior-private.mjs','prior-options.mjs','prior-provider.mjs','prior-reader.mjs','deny-private-apis.mjs','public-returning-gate.mjs','extracted-class.mjs']).has(filename)){
  throw Error('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE');
 }
}

// Known diagnostic payloads must not ship even under ordinary runtime names.
const diagnosticMarkers=["OPERATOR_ORIGIN_BINDING_INVALID","imortal-operator-instruction-origin-requirements-v1","I_Mortal operator instruction origin acceptance","Privileged LOCAL TEST FIXTURE only; no production authority or network.","Native public transport fixture against real Python signed registry protocol.","#include \"adapter_vectors.h\"","REPOSITORY_STAGING_QUARANTINE_REQUIRED","REPOSITORY_PACKAGES_DENIED","REPOSITORY_STATUS_DECODE_DENIED","REPOSITORY_VERIFIER_OUTPUT_DENIED","REPOSITORY_VERIFIER_PIPE_DENIED","REPOSITORY_SEALED_PAYLOAD_DENIED","REPOSITORY_PAYLOAD_HANDOFF_DENIED","I_Mortal_LINUX_VERIFIER_OWNER_DENIED","I_Mortal_VERIFIER_CGROUP_TRANSFER_DENIED","I_Mortal_VERIFIER_PREPARATION_DENIED","I_Mortal_spawn_frozen_verifier_probe","REPOSITORY_INDEX_BINDING_DENIED","REPOSITORY_SCOPE_OR_FRESHNESS_DENIED","REPOSITORY_METADATA_DENIED","I_MORTAL_LEGACY_AGGREGATE_TEST_SCOPE_UNQUALIFIED","I_Mortal unselected public binding decoder","func TestPublicLifecycleGraph","I_MORTAL_NATIVE_CHECKER_BOUNDARY_CASES=","I_MORTAL_PLATFORM_JSON_CASES=","I_MORTAL_DIAGNOSTIC_","I_MORTAL_RECOVERY_CONSTRUCTOR_CASES=","I_Mortal recovery native transport integration candidate","I_MORTAL_EMAIL_METADATA_CASES=","I_MORTAL_SHARED_RECOVERY_CASES=","I_MORTAL_RECOVERY_BOUNDARY_CASES=","I_MORTAL_RECOVERY_FULL_PUBLIC_CHECKS=","I_MORTAL_SCALING_SERVICE_CHECKS=","I_MORTAL_FIXED_GATE_CHECK=","I_MortalTaskTerminalFixture", "I_MortalPublicTaskWalletFixture", "I_MortalPublicWalletFixture", "SDK_OPERATION_FORBIDDEN", "CRYPTO_OPERATION_FORBIDDEN", "I_MORTAL_FORBIDDEN_CALLS=", "I_MORTAL_OTHER_SDK_CALLS=", "I_MORTAL_ADDRESS_STANDIN_CALLS=", "I_MORTAL_RUNNER_DENIED=", "STORAGE_DOUBLE_UNUSED", "DIGEST_DOUBLE_UNUSED", "SIGNER_DOUBLE_UNUSED", "PUBLIC_CCXT_DOUBLE_MUST_NOT_RUN", "PUBLIC_ETHERS_DOUBLE_MUST_NOT_RUN", "TRANSACTION_DECODE_DOUBLE_MUST_NOT_RUN", "PLAN_DOUBLE_MUST_NOT_RUN", "SUBMISSION_DOUBLE_MUST_NOT_RUN", "PRIVATE_API_FORBIDDEN_IN_DIAGNOSTIC", "I_Mortal_PUBLIC_FIXTURE_FAILED", "I_Mortal browser public-result fixture"];
const bytePrototype=Object.getPrototypeOf(Uint8Array.prototype);
const byteGetter=name=>Object.getOwnPropertyDescriptor(bytePrototype,name).get;
const byteLength=byteGetter('byteLength'),byteOffset=byteGetter('byteOffset'),byteBuffer=byteGetter('buffer');
const arrayBufferLength=Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,'byteLength').get;
function boundedBufferView(raw,limit){
 try{
  if(diagnosticTypes.isProxy(raw)||!raw||typeof raw!=='object'||Object.getPrototypeOf(raw)!==Buffer.prototype)throw Error();
  const length=byteLength.call(raw),buffer=byteBuffer.call(raw);
  arrayBufferLength.call(buffer); // Shared storage is not a stable input snapshot.
  if(length>limit)throw Error();
  return Buffer.from(buffer,byteOffset.call(raw),length);
 }catch{throw Error('BOUNDED_DIAGNOSTIC_CONTENT_REQUIRED');}
}
const contentMarkers=[...diagnosticMarkers,'DEVICE_WALLET_SEALING_FAILED','IMWLT001',
 'imortal-pilot-release-dual-approval-v1','PILOT_RELEASE_SIGNATURE_DENIED',
 'ANALYSIS_CONVERSATION_FRAME_INVALID','ANALYSIS_INSPECTION_PACKET_INVALID',
 'CONVERSATION_COMPLETED_FIXTURE_DENIED','CONVERSATION_COMPLETED_RELEASE_PASS',
 'CONVERSATION_COMPLETED_BRIDGE_RELEASE_PASS',
 'CONVERSATION_SUBSTITUTED_DECISION_DENIED_PASS','CONVERSATION_SUBSTITUTED_REQUEST_DENIED_PASS',
 'CONVERSATION_FIXTURE_INSPECTOR_DENIED',
 'review-only-single-go-archive',
 'review-only-replay-closure-exec-seal',
 '"state":"completed","message":"Public fixture reply"'];

export function assertNoDiagnosticContent(raw){
 raw=boundedBufferView(raw,8*1024*1024);
 // Known retired generator content is excluded even under flattened names.
 for(const marker of contentMarkers){
  const le=Buffer.from(marker,'utf16le'),be=Buffer.from(le);be.swap16();
  if(raw.includes(Buffer.from(marker))||raw.includes(le)||raw.includes(be))throw Error('DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE');
 }
 if(raw.includes(Buffer.from('\\u00'))){
  const text=raw.toString('latin1');
  if(/^(?:\xEF\xBB\xBF)?\s*[\[{]/.test(text)){
   const normalized=text.replace(/\\u00([0-7][0-9a-fA-F])/g,(_,hex)=>String.fromCharCode(Number.parseInt(hex,16)));
   for(const marker of ['OPERATOR_ORIGIN_BINDING_INVALID','imortal-operator-instruction-origin-requirements-v1','I_Mortal operator instruction origin acceptance']){
    if(normalized.includes(marker))throw Error('DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE');
   }
  }
 }
}

// Large public media receives the same known-marker check without increasing
// the existing 8 MiB per-scan budget. Overlap covers UTF-16 boundary splits.
export function assertNoDiagnosticAssetContent(raw){
 raw=boundedBufferView(raw,256*1024*1024);
 const overlap=Math.max(...contentMarkers.map(marker=>Buffer.byteLength(marker,'utf16le')))-1;
 const chunk=4*1024*1024;
 for(let offset=0;offset<raw.length;offset+=chunk){
  assertNoDiagnosticContent(raw.subarray(Math.max(0,offset-overlap),Math.min(raw.length,offset+chunk)));
 }
}
