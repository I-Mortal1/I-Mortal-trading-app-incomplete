"""Fail-closed static release-content checks, not a proof of secret absence."""
import json
from pathlib import PurePosixPath
import re
import stat
import unicodedata
import importlib.util
from pathlib import Path

_ENCODED=None

def assert_local_public_audit_path(path, private_components):
    if path.anchor.startswith(('//', chr(92) * 2)):
        raise ValueError('LOCAL_RELEASE_PATH_REQUIRED')
    parts=(unicodedata.normalize('NFKC',part).casefold().rstrip(' .') for part in path.parts[1:])
    if any(part in private_components or part.startswith('.env') or ':' in part for part in parts):
        raise ValueError('PRIVATE_SOURCE_PATH_DENIED')


def assert_unlinked_audit_parents(path):
    if '..' in path.parts:
        raise ValueError('UNLINKED_INPUT_REQUIRED')
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0)&0x400:
            raise ValueError('UNLINKED_INPUT_REQUIRED')


def assert_production_member_name(name):
    """I_Mortal known diagnostic path exclusion, not binary-content proof.

    Only production packagers call this; private reviewed fixture handoffs still
    require their separate content checks. Never return rejected input values.
    """
    if (type(name) is not str or not 1<=len(name)<=4096 or name.startswith('/')
            or '\\' in name or any(unicodedata.category(c) in ('Cc','Cf','Cs') for c in name)
            or len(name.encode('utf-8')) > 4096):
        raise ValueError('PRODUCTION_MEMBER_PATH_REQUIRED')
    parts=name.split('/')
    if any(p in ('','.','..') or p.endswith((' ','.')) for p in parts):raise ValueError('PRODUCTION_MEMBER_PATH_REQUIRED')
    folded=[unicodedata.normalize('NFKC',p).casefold() for p in parts]
    if len('/'.join(folded).encode('utf-8')) > 4096:
        raise ValueError('PRODUCTION_MEMBER_PATH_REQUIRED')
    if any(p in ('','.','..') or p.endswith((' ','.')) or any(c in p for c in '/\\:<>"|?*') for p in folded):
        raise ValueError('PRODUCTION_MEMBER_PATH_REQUIRED')
    # Reject Windows device aliases on every packaging host, including extensions.
    devices={'con','prn','aux','nul','conin$','conout$'}|{prefix+str(i) for prefix in ('com','lpt') for i in range(1,10)}
    if any(p.split('.',1)[0].rstrip(' ') in devices for p in folded):
        raise ValueError('PRODUCTION_MEMBER_PATH_REQUIRED')
    forbidden={'test','tests','fixtures','diagnostic','diagnostics','operator-tools',
               'recipient-proof-tests','root-bridge-tests','__pycache__','artifacts',
               'i_mortal-production-admission-candidates','i_mortal-journal-checkpoint-candidate'}
    filename=folded[-1]
    if any(stem in filename for stem in ('i_mortaltaskterminalfixture', 'i_mortalpublictaskwalletfixture', 'i_mortalpublicwalletfixture')):
        raise ValueError('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE')
    if 'i_mortal-incident-recovery' in folded or filename.startswith(('i_mortal-incident-recovery-','i_mortal_incident_recovery_','i_mortalincidentrecovery','imortalincidentrecovery')):
        raise ValueError('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE')
    if any(p=='i_mortal-protected-private-storage' for p in folded) or folded[-1].startswith(('i_mortal-protected-storage-','i_mortal_protected_storage_','imortalprotectedstorage')):
        raise ValueError('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE')
    # Unaccepted modules must not bypass directory denial when flattened.
    unselected={'supervisor_request_endpoint', 'supervisor_public_request_sender', 'supervisor_child_lifecycle', 'supervisor_pipe_binding', 'supervisor_market_gate', 'supervisor_event_loop', 'supervisor_public_response_reader', 'market_request_frame', 'i_mortal_clock_retirement_client', 'i_mortal_clock_retirement_wire', 'i_mortal_clock_request_binding', 'i_mortalclockretirementchannelclient', 'i_mortal_clock_retirement_sql_adapter', 'i_mortal_clock_retirement_channel_receiver', 'i_mortal_clock_retirement_receiver', 'i_mortal_clock_pending_sql_adapter', 'i_mortal_clock_retirement_channel_wire', 'i_mortal_clock_checkpoint_transition', 'i_mortal_clock_retirement_channel_adapter', 'i_mortal_clock_pending_binding', 'i_mortal_clock_retirement_binding'}
    unselected.add('receiver_guardian_deadline')
    unselected.update(('guardian_kernel_fixture','registry_adapter_acceptance','registry_adapter_fixture'))
    unselected.update(('adapter_vectors', 'registry_signed_flow_fixture', 'registry_ipc_fixture', 'execution_registry_exec_fixture', 'execution_registry_alias_fixture', 'provider_exec_fixture', 'provider_exec_group_fixture', 'provider_bridge_fixture', 'protected_worker_fixture', 'provider_sign_fixture', 'worker_fixture'))
    unselected.add('i_mortal_signing_participant_binding')
    unselected.update(('pilot_release_intent', 'pilot_release_signatures'))
    unselected.add('i_mortal-unqualified-test-entrypoint')
    unselected.update({'repository_verifier_status', 'operator_origin_binding', 'i_mortal-operator-instruction-origin'})
    unselected.add('repository_packages')
    unselected.add('i_mortal_repository_staging')
    unselected.update({'repository_verifier_output', 'i_mortal_linux_verifier_owner', 'repository_sealed_payload', 'i_mortal_linux_verifier_cgroup_probe', 'repository_metadata', 'i_mortal_linux_verifier_transfer', 'repository_payload_handoff', 'repository_verifier_pump', 'repository_index', 'repository_freshness', 'i_mortal_linux_verifier_prepare'})
    unselected.update({
        'workload_public_result', 'i_mortalpublicworkloadresult', 'analysis_conversation_frame',
        'direct_conversation_node_entry', 'direct-conversation-node-entry',
        'analysis_inspection_packet',
        'replay-exec-seal-review-only', 'staged-replay-store.a',
        'launcher_conversation_completed_fixture', 'launcher_conversation_completed_collect',
        'launcher_conversation_completed_binding', 'launcher_conversation_completed_run',
        'launcher_conversation_completed_root_runner', 'conversation-completed-fixture',
        'conversation-completed-runner-pins',
        'conversation_entry_arguments', 'conversation_entry_descriptors',
        'i_mortal-public-workload-result', 'i_mortal-workload-attachment-native',
        'publicworkloadresultcodec', 'publicworkloadresult',
        'publicresultinstrumentation', 'publicresulttests',
        'i_mortalpublicresultdiagnostic',
    })
    unselected.add('i_mortal_taskscopecandidate')
    unselected.add('i_mortal_taskstatecandidate')
    if filename.startswith(('launcher_conversation_completed_bridge_',
                            'conversation-completed-bridge-')):
        raise ValueError('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE')
    if any(stem in filename for stem in ('i_mortal_taskscopecandidate','i_mortal_taskstatecandidate','i_mortal-recovery-native-transport')):
        raise ValueError('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE')
    if any(filename==stem or filename.startswith(stem+'.') for stem in unselected):
        raise ValueError('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE')
    if (any(p in forbidden or p.endswith('-tests') for p in folded)
            or filename.startswith('test_') or '.tests.' in filename
            or filename.endswith(('.test.js','.test.mjs','.spec.js','.spec.mjs','_test.go'))
            or '_operator_probe.' in filename
            or filename.endswith(('diagnostic.dll','diagnostic.exe'))
            or filename in {'testhost.dll','testhost.exe','envelopechecks.kt','supervised_principal_fixture.py',
                            'run-after-approval.py','check-preparation.py','fixture.py','fixture.mjs','prior-base.mjs','prior-action.mjs','prior-internal.mjs','prior-private.mjs','prior-options.mjs','prior-provider.mjs','prior-reader.mjs','deny-private-apis.mjs','public-returning-gate.mjs','extracted-class.mjs'}):
        raise ValueError('DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE')
_DIAGNOSTIC_MARKERS=('OPERATOR_ORIGIN_BINDING_INVALID','imortal-operator-instruction-origin-requirements-v1','I_Mortal operator instruction origin acceptance','Privileged LOCAL TEST FIXTURE only; no production authority or network.','Native public transport fixture against real Python signed registry protocol.','#include "adapter_vectors.h"','REPOSITORY_STAGING_QUARANTINE_REQUIRED','REPOSITORY_PACKAGES_DENIED','REPOSITORY_STATUS_DECODE_DENIED','REPOSITORY_VERIFIER_OUTPUT_DENIED','REPOSITORY_VERIFIER_PIPE_DENIED','REPOSITORY_SEALED_PAYLOAD_DENIED','REPOSITORY_PAYLOAD_HANDOFF_DENIED','I_Mortal_LINUX_VERIFIER_OWNER_DENIED','I_Mortal_VERIFIER_CGROUP_TRANSFER_DENIED','I_Mortal_VERIFIER_PREPARATION_DENIED','I_Mortal_spawn_frozen_verifier_probe','REPOSITORY_INDEX_BINDING_DENIED','REPOSITORY_SCOPE_OR_FRESHNESS_DENIED','REPOSITORY_METADATA_DENIED','I_MORTAL_LEGACY_AGGREGATE_TEST_SCOPE_UNQUALIFIED','I_Mortal unselected public binding decoder','func TestPublicLifecycleGraph','I_MORTAL_NATIVE_CHECKER_BOUNDARY_CASES=','I_MORTAL_PLATFORM_JSON_CASES=','I_MORTAL_DIAGNOSTIC_','I_MORTAL_RECOVERY_CONSTRUCTOR_CASES=','I_Mortal recovery native transport integration candidate','I_MORTAL_EMAIL_METADATA_CASES=','I_MORTAL_SHARED_RECOVERY_CASES=','I_MORTAL_RECOVERY_BOUNDARY_CASES=','I_MORTAL_RECOVERY_FULL_PUBLIC_CHECKS=','I_MORTAL_SCALING_SERVICE_CHECKS=','I_MORTAL_FIXED_GATE_CHECK=','I_MortalTaskTerminalFixture', 'I_MortalPublicTaskWalletFixture', 'I_MortalPublicWalletFixture', 'SDK_OPERATION_FORBIDDEN', 'CRYPTO_OPERATION_FORBIDDEN', 'I_MORTAL_FORBIDDEN_CALLS=', 'I_MORTAL_OTHER_SDK_CALLS=', 'I_MORTAL_ADDRESS_STANDIN_CALLS=', 'I_MORTAL_RUNNER_DENIED=', 'STORAGE_DOUBLE_UNUSED', 'DIGEST_DOUBLE_UNUSED', 'SIGNER_DOUBLE_UNUSED', 'PUBLIC_CCXT_DOUBLE_MUST_NOT_RUN', 'PUBLIC_ETHERS_DOUBLE_MUST_NOT_RUN', 'TRANSACTION_DECODE_DOUBLE_MUST_NOT_RUN', 'PLAN_DOUBLE_MUST_NOT_RUN', 'SUBMISSION_DOUBLE_MUST_NOT_RUN', 'PRIVATE_API_FORBIDDEN_IN_DIAGNOSTIC', 'I_Mortal_PUBLIC_FIXTURE_FAILED', 'I_Mortal browser public-result fixture')

def assert_no_diagnostic_content(raw):
    if type(raw) is not bytes or len(raw)>256*1024*1024:raise ValueError('BOUNDED_DIAGNOSTIC_CONTENT_REQUIRED')
    # Known retired generator content stays excluded under renamed members.
    markers=_DIAGNOSTIC_MARKERS+('DEVICE_WALLET_SEALING_FAILED','IMWLT001',
                                 'imortal-pilot-release-dual-approval-v1',
                                 'PILOT_RELEASE_SIGNATURE_DENIED',
                                 'ANALYSIS_CONVERSATION_FRAME_INVALID',
                                 'ANALYSIS_INSPECTION_PACKET_INVALID',
                                 'CONVERSATION_COMPLETED_FIXTURE_DENIED',
                                 'CONVERSATION_COMPLETED_RELEASE_PASS',
                                 'CONVERSATION_COMPLETED_BRIDGE_RELEASE_PASS',
                                 'CONVERSATION_SUBSTITUTED_DECISION_DENIED_PASS',
                                 'CONVERSATION_SUBSTITUTED_REQUEST_DENIED_PASS',
                                 'CONVERSATION_FIXTURE_INSPECTOR_DENIED',
                                 'review-only-single-go-archive',
                                 'review-only-replay-closure-exec-seal',
                                 '"state":"completed","message":"Public fixture reply"')
    if any(marker.encode(encoding) in raw for marker in markers for encoding in ('utf-8','utf-16-le','utf-16-be')):
        raise ValueError('DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE')

    # JSON uses ASCII escapes for these three operator-only markers.
    if (len(raw) <= 8 * 1024 * 1024 and b'\\u00' in raw
            and raw.removeprefix(b'\xef\xbb\xbf').lstrip().startswith((b'{', b'['))):
        normalized = re.sub(rb'\\u00([0-7][0-9a-fA-F])',
                            lambda match: bytes((int(match[1], 16),)), raw)
        if any(marker in normalized for marker in (
            b'OPERATOR_ORIGIN_BINDING_INVALID',
            b'imortal-operator-instruction-origin-requirements-v1',
            b'I_Mortal operator instruction origin acceptance',
        )):
            raise ValueError('DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE')


_KEY_CODES=frozenset(('PARSEABLE_PRIVATE_DER_REVIEW_REQUIRED',
    'KEYPAIR_SHAPED_ARRAY_REVIEW_REQUIRED',
    'PARSEABLE_PRIVATE_PEM_REVIEW_REQUIRED','PASSWORD_REQUIRED_PEM_REVIEW_REQUIRED',
    'PASSWORD_REQUIRED_DER_REVIEW_REQUIRED','PRIVATE_JWK_REVIEW_REQUIRED',
    'CHECKSUM_VALID_WIF_REVIEW_REQUIRED','CHECKSUM_VALID_BIP39_REVIEW_REQUIRED',
    'VALID_SOLANA_KEYPAIR_ARRAY_REVIEW_REQUIRED','PRIVATE_RSA_XML_REVIEW_REQUIRED'))

def assert_encoded_public_content(raw):
    """Bounded release-input guard; fixed codes only, never candidate values."""
    global _ENCODED
    if type(raw) is not bytes or len(raw)>8*1024*1024:
        raise ValueError('BOUNDED_ENCODED_RELEASE_CONTENT_REQUIRED')
    if _ENCODED is None:
        try:
            spec=importlib.util.spec_from_file_location('release_encoded_material',Path(__file__).with_name('encoded_material.py'))
            module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        except Exception:raise ValueError('RELEASE_CONTENT_SCANNER_UNAVAILABLE') from None
        _ENCODED=module
    # Match this release guard's existing structural JSON budget. The repository
    # source census intentionally retains its separate 10,000-node default.
    # Large release manifests legitimately contain hundreds of SHA-256 values;
    # each can match both hex and base64 recognizers. Inspect more candidates,
    # without exempting hash-shaped strings or dropping any limit findings.
    # The 4 MiB aggregate decoded-data cap and 8 MiB input cap still apply.
    codes=set(_ENCODED.inspect_encoded(raw,max_json_nodes=100000,max_candidates=8192))
    if codes&_KEY_CODES:raise ValueError('ENCODED_PRIVATE_MATERIAL_IN_RELEASE')
    if any('LIMIT_REACHED' in code for code in codes):raise ValueError('RELEASE_CONTENT_SCAN_INCOMPLETE')
    if 'DUPLICATE_JSON_FIELD_REVIEW_REQUIRED' in codes:raise ValueError('AMBIGUOUS_RELEASE_JSON')

PRIVATE_PEM=re.compile(
    rb'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\r\n]+'
    rb'(?:Proc-Type:[^\r\n]{1,128}\r?\nDEK-Info:[^\r\n]{1,256}\r?\n\r?\n)?'
    rb'(?:[A-Za-z0-9+/=]+[\r\n]+){1,2048}'
    rb'-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----')
SECRET_FIELDS=frozenset(('privatekey','encryptedprivatekey','walletprivatekey',
    'mnemonic','seed','seedphrase','recoveryphrase','apikey','apisecret',
    'clientsecret','accesstoken','refreshtoken','smtppassword','password',
    'secretkey','signingprivatekey','encryptedseed','privatekeypem'))
_TEXT_BYTES=b'\t\n\r'+bytes(range(32,127))

def assert_public_content(name,raw):
    """Never log or return the suspected material, field value or parse error."""
    if type(name) is not str or type(raw) is not bytes or len(raw)>256*1024*1024:
        raise ValueError('BOUNDED_PUBLIC_CONTENT_REQUIRED')
    assert_no_diagnostic_content(raw)
    views=[raw]
    for encoding,marker in (('utf-16-le','-----BEGIN'.encode('utf-16-le')),
                            ('utf-16-be','-----BEGIN'.encode('utf-16-be'))):
        if marker in raw:views.append(raw.decode(encoding,errors='ignore').encode('utf-8'))
    # Script/config literals may encode line breaks even outside JSON files.
    views += [view.replace(b'\\r',b'\r').replace(b'\\n',b'\n') for view in views]
    if any(PRIVATE_PEM.search(view) for view in views):raise ValueError('PRIVATE_MATERIAL_IN_RELEASE')
    suffix=PurePosixPath(name).suffix.lower()
    if suffix!='.json':
        if suffix in ('.py','.js','.mjs','.html','.css','.txt','.yaml','.yml','.toml','.conf','.ini','.xml',
                      '.swift','.kt','.kts','.cs','.ps1','.sh','.go','.rs','.sol','.xcconfig','.plist',
                      '.h','.modulemap','.pbxproj','.pem','.key','.der','.p8','.pk8'):
            assert_encoded_public_content(raw)
        elif len(raw)<=8*1024*1024 and (not raw.translate(None,_TEXT_BYTES) or
                32<=len(raw)<=65536 and raw.startswith(b'0')):
            # Content, not a filename, determines whether a plain encoded text
            # payload or bounded ASN.1 container needs inspection. Binary media
            # and compiled libraries still need their separate artifact reviews.
            assert_encoded_public_content(raw)
        return
    try:
        def pairs(items):
            row={}
            for key,value in items:
                if key in row:raise ValueError()
                row[key]=value
            return row
        def constant(_):raise ValueError()
        value=json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)
        pending=[(value,0)];count=0
        while pending:
            item,depth=pending.pop();count+=1
            if count>100000 or depth>64:raise ValueError()
            if type(item) is dict:
                # JWK private parameters use terse standard names, not privateKey.
                # Public verification JWKs remain valid release material.
                if item.get('kty') in ('RSA','EC','OKP') and 'd' in item:raise ValueError()
                if item.get('kty')=='oct' and 'k' in item:raise ValueError()
                for key,child in item.items():
                    if re.sub('[^a-z0-9]','',key.lower()) in SECRET_FIELDS:raise ValueError()
                    pending.append((child,depth+1))
            elif type(item) is list:pending.extend((child,depth+1) for child in item)
            elif type(item) is str and PRIVATE_PEM.search(item.encode('utf-8')):raise ValueError()
    except Exception:raise ValueError('PRIVATE_OR_INVALID_RELEASE_JSON') from None
    assert_encoded_public_content(raw)
