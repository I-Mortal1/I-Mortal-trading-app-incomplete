"""I_Mortal TLS clock V2 authority/replay integrity, never runtime admission."""
from pathlib import Path
import hashlib,importlib.util
HELPER=Path(__file__).with_name('verify_tls_clock_v2.py')
if hashlib.sha256(HELPER.read_bytes()).hexdigest()!='0a880ae062a464fb599aacf435f1b33acc1426b2687c74bda0fc161d0c495779':raise ValueError('PINNED_V2_VERIFIER_REQUIRED')
s=importlib.util.spec_from_file_location('I_Mortal_v2_pair_base',HELPER);v=importlib.util.module_from_spec(s);s.loader.exec_module(v)
REPLAY='artifacts/I_Mortal-replay-go-closure-20261105-review'
PINS={REPLAY+'/service-build-inputs.squashfs':'8f94fb89de30bf789f6b356821820d7a494d4b3247258538d3d2143c12ff9644',REPLAY+'/manifest.json':'84ebf1da8c6393759c0827d3a801171f699febf8fc8c73becf25c270d742836f',REPLAY+'/build-review.json':'2a0bd9fec2c20770bd6208a520babdc3012b48f441cfe2bf80663ea8018b0a0a'}
NATIVE='build-inputs/native/staged-replay-decision-v1-core.a'
NATIVE_HASH='5851785c34b4922b59a479f8bd17b8cc0da056ce4c94fd9f78dd07fcf0836bfb'
FIRST='imortal.local/staged-replay-store'
def validate_metadata(native,replay,review):
    v.disabled(native);v.disabled(replay)
    v.require(native.get('protocol')=='imortal-receiver-multi-root-candidate-v2' and replay.get('protocol')=='imortal-staged-replay-go-build-input-v1' and replay.get('target')=='linux-amd64-v1-cgo0','EXACT_V2_REPLAY_PROTOCOL_REQUIRED')
    rows=v.files(replay,97);packages=replay.get('packages')
    v.require(type(packages) is dict and len(packages)==97 and FIRST in packages and 'golang.org/x/sys/unix' in packages and replay.get('compiler_intrinsics')==['unsafe'],'EXACT_REPLAY_CLOSURE_REQUIRED')
    v.require(set(rows)=={v.PREFIX+n+'.a' for n in packages},'EXACT_REPLAY_ARCHIVE_SET_REQUIRED')
    for n,row in packages.items():
        v.require(type(row) is dict and set(row)=={'sha256','imports','standard'} and type(row['standard']) is bool and v.exact_hash(row['sha256']) and row['sha256']==rows[v.PREFIX+n+'.a']['sha256'],'REPLAY_ARCHIVE_BINDING_REQUIRED')
        imports=row['imports'];v.require(type(imports) is list and len(imports)<=256 and all(type(i) is str and (i in packages or i=='unsafe') for i in imports) and len(imports)==len(set(imports)),'CLOSED_REPLAY_IMPORTS_REQUIRED')
    seen=set();visiting=set()
    def walk(n):
        if n=='unsafe' or n in seen:return
        v.require(n not in visiting,'REPLAY_IMPORT_CYCLE_DENIED');visiting.add(n)
        for other in packages[n]['imports']:walk(other)
        visiting.remove(n);seen.add(n)
    for n in packages:walk(n)
    role=native.get('required_roles',{}).get('native_staged_replay_build_archive')
    v.require(role==dict(path=NATIVE,sha256=NATIVE_HASH) and native['files'][NATIVE]['sha256']==NATIVE_HASH,'EXACT_NATIVE_REPLAY_ARCHIVE_REQUIRED')
    # The immutable legacy build review has no entrypoint field. It must explicitly
    # deny executable packaging; absence is not used as an accepting default.
    v.require('production_entrypoint' not in review and all(review.get(k) is False for k in ('production_ready','live_signing_enabled','full_identifier_obfuscation','production_service_executable_packaged','operator_fixtures_packaged','independent_service_deployment_accepted')),'DISABLED_REPLAY_REVIEW_REQUIRED')
    v.require(type(review.get('package_archives')) is int and review['package_archives']==97 and review.get('first_party_archive_sha256')==packages[FIRST]['sha256'],'REPLAY_REVIEW_ARCHIVE_REQUIRED')
    v.require(all(review.get(k) is True for k in ('all_dependency_archives_reproducible','two_images_identical','two_full_readbacks_verified','go_module_verify_passed','ambient_go_environment_disabled','workspace_overrides_disabled')),'REPLAY_BUILD_EVIDENCE_REQUIRED')
    authority=native['go_authority_dependency_closure']['packages'];shared=set(authority)&set(packages)
    v.require(len(shared)==96 and all(authority[n]['sha256']==packages[n]['sha256'] for n in shared),'SHARED_DEPENDENCY_ARCHIVES_REQUIRED')
    a=native['input_sha256'];b=replay.get('input_sha256');v.require(type(b) is dict and 1<=len(b)<=2048 and all(type(n) is str and v.exact_hash(h) for n,h in b.items()),'REPLAY_SOURCE_PINS_REQUIRED')
    sources=set(a)&set(b);v.require(len(sources)==25 and all(a[n]==b[n] for n in sources),'SHARED_SOURCE_BINDINGS_REQUIRED')
    return dict(native_file_records=1350,replay_archive_files=97,authority_dependency_archives=193,shared_dependency_archives=96,shared_source_inputs=25)
def validate(root=v.ROOT):
    root=Path(root).resolve();base=v.validate(root);pins=dict(base['input_sha256'])
    def read(n,h=None,maximum=128*1024*1024):
        raw,digest=v.read_public(root,n,h,maximum);v.require(n not in pins or pins[n]==digest,'INPUT_CHANGED');pins[n]=digest;return raw
    native=v.document(read(v.NEW+'/manifest.json',v.PINS[v.NEW+'/manifest.json'],2*1024*1024))
    replay=v.document(read(REPLAY+'/manifest.json',PINS[REPLAY+'/manifest.json'],2*1024*1024));review=v.document(read(REPLAY+'/build-review.json',PINS[REPLAY+'/build-review.json'],2*1024*1024))
    read(REPLAY+'/service-build-inputs.squashfs',PINS[REPLAY+'/service-build-inputs.squashfs'])
    result=validate_metadata(native,replay,review)
    v.require(review.get('image_sha256')==PINS[REPLAY+'/service-build-inputs.squashfs'] and review.get('manifest_sha256')==PINS[REPLAY+'/manifest.json'],'REPLAY_IMAGE_REVIEW_BINDING_REQUIRED')
    for source in (replay.get('input_sha256'),review.get('input_sha256')):
        v.require(type(source) is dict and 1<=len(source)<=2048,'REPLAY_SOURCE_PINS_REQUIRED')
        for n,h in source.items():v.require(v.exact_hash(h),'EXACT_SOURCE_HASH_REQUIRED');read(n,h)
    for n,h in list(pins.items()):read(n,h)
    return dict(title='I_Mortal V2 authority replay pair integrity',**result,input_sha256=pins,pair_integrity_consistent=True,canonical_rollout_selection_changed=False,production_installation_allowed=False,independent_service_deployment_accepted=False,contained_execution_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
if __name__=='__main__':raise SystemExit('FIXED_OPERATOR_RUNNER_REQUIRED; no deployment or signing API')


