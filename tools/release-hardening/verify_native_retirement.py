"""I_Mortal fixed native retirement/replay integrity; never admission."""
from pathlib import Path
import hashlib,importlib.util
HERE=Path(__file__).resolve().parent
def module(name,file,pin):
    path=HERE/file
    if hashlib.sha256(path.read_bytes()).hexdigest()!=pin:raise ValueError('PINNED_HELPER_REQUIRED')
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
p=module('I_Mortal_retirement_pair','verify_tls_clock_pair_v2.py','837bb9b65bbc82dbf8c4ad3aeea70295d4396c24a77cdc9c49913cdbeea3da0f')
v=p.v
NEW='artifacts/I_Mortal-native-retirement-runtime-20261106-review'
ARCHIVES='artifacts/I_Mortal-native-archive-renewal-20261106/native-inputs-r3'
PINS={NEW+'/manifest.json':'bd71b497d54de4290ac2baa793ec5612fa4d6ab6a81e5e07d69ddd7198979099',
 NEW+'/receiver-roots.squashfs':'dd4e7d881b22805d2a0505f9b1439b6b3dcd751d3a866940ca7b9cbfe997e513',
 NEW+'/build-review.json':'31db88da261e0cff43ffd8716c4c671ec4ab791addb6836cd1a72f557fd9f32d',
 ARCHIVES+'/manifest.json':'018449e532f8a568ca7cc36dfa8c02352a651e32b41a419884ec7155f85ba78e',
 ARCHIVES+'/native-build-inputs.squashfs':'c84dbe4b93c6380c8986ddce1ce1e8d5070d1ae7dcfbaac650952060c549fc44'}
DRIFT={'components/tee-secret-runtime/'+n for n in ('control_approval.c','control_approval.h','tests/test_control_approval.c','control_authority_guarded.c','control_authority_reply.c','control_authority_exchange.c','control_authority_context.c','control_authority_context.h','control_nonce_request.c')}
CHANGED={'build-inputs/native/control-authority-complete.a','build-inputs/native/control-v2-core.a'}

def validate_metadata(old,native,archives,review):
    for m in (old,native,archives,review):v.disabled(m)
    a=v.files(old,1350);n=v.files(native,1350);c=v.files(archives,8)
    v.require(old.get('protocol')==native.get('protocol')=='imortal-receiver-multi-root-candidate-v2' and archives.get('protocol')=='imortal-native-dependency-input-v1','EXACT_PROTOCOL_REQUIRED')
    v.require(set(native)==set(old)|{'native_retirement_revision'} and all(native[k]==old[k] for k in old if k not in ('files','required_roles','input_sha256')),'EXACT_MANIFEST_REVISION_REQUIRED')
    v.require(set(n)==set(a) and {k for k in a if a[k]!=n[k]}==CHANGED,'EXACT_TWO_ARCHIVE_DELTA_REQUIRED')
    v.require(set(c)=={k for k in a if k.startswith('build-inputs/native/') and k.endswith('.a')} and all(n[k]==r for k,r in c.items()),'EXACT_NATIVE_ARCHIVES_REQUIRED')
    roles={k:dict(r,path=r['path'],sha256=n[r['path']]['sha256']) for k,r in old['required_roles'].items()}
    v.require(native.get('required_roles')==roles and native.get('release_approved') is False,'EXACT_ROLE_BINDINGS_REQUIRED')
    revision=dict(source_manifest_sha256=PINS[ARCHIVES+'/manifest.json'],source_image_sha256=PINS[ARCHIVES+'/native-build-inputs.squashfs'],changed_files=sorted(CHANGED))
    v.require(native.get('native_retirement_revision')==revision,'EXACT_NATIVE_REVISION_REQUIRED')
    prior=old.get('input_sha256');current=native.get('input_sha256');source=archives.get('source_sha256')
    v.require(all(type(d) is dict and 1<=len(d)<=2048 and all(type(k) is str and v.exact_hash(h) for k,h in d.items()) for d in (prior,current,source)),'SOURCE_HASH_MAPS_REQUIRED')
    extras={v.NEW+'/manifest.json',v.NEW+'/receiver-roots.squashfs',ARCHIVES+'/manifest.json',ARCHIVES+'/native-build-inputs.squashfs','tools/assemble-native-retirement-image.py'}
    v.require(set(current)==set(prior)|set(source)|extras and {k for k in prior if current[k]!=prior[k]}==DRIFT and all(current[k]==h for k,h in source.items()),'EXACT_SOURCE_REVISION_REQUIRED')
    v.require(all(review.get(k) is False for k in ('installed','selected_for_rollout','contained_runtime_execution_accepted','all_five_platforms_accepted')),'PENDING_ONLY_REQUIRED')
    v.require(type(review.get('files_verified')) is int and review['files_verified']==1350 and review.get('preserved_files')==1348 and review.get('added_files')==0 and review.get('changed_files')==sorted(CHANGED) and review.get('source_revision_paths')==sorted(DRIFT),'EXACT_BUILD_COUNTS_REQUIRED')
    v.require(review.get('two_images_identical') is True and review.get('two_full_readbacks_verified') is True and review.get('image_sha256')==PINS[NEW+'/receiver-roots.squashfs'] and review.get('manifest_sha256')==PINS[NEW+'/manifest.json'],'EXACT_BUILD_BINDING_REQUIRED')
    v.require(archives.get('rebuilt_archive_denial_cases')==26 and all(archives.get(k) is True for k in ('baseline_symbol_coverage_complete','repeated_objects_and_archives_identical','two_images_identical','two_full_readbacks_verified')),'NATIVE_REBUILD_EVIDENCE_REQUIRED')
    return dict(files_verified=1350,preserved_files=1348,changed_archives=2)

def validate(root=v.ROOT):
    root=Path(root).resolve();pins={}
    def read(n,h=None,maximum=128*1024*1024):
        raw,digest=v.read_public(root,n,h,maximum);v.require(n not in pins or pins[n]==digest,'INPUT_CHANGED');pins[n]=digest;return raw
    def doc(n,h):return v.document(read(n,h,2*1024*1024))
    old=doc(v.NEW+'/manifest.json',v.PINS[v.NEW+'/manifest.json'])
    origin=doc(v.BASE+'/manifest.json',v.PINS[v.BASE+'/manifest.json'])
    closure=doc(v.CLOSURE+'/manifest.json',v.PINS[v.CLOSURE+'/manifest.json'])
    v.validate_metadata(origin,closure,old)
    native=doc(NEW+'/manifest.json',PINS[NEW+'/manifest.json']);archives=doc(ARCHIVES+'/manifest.json',PINS[ARCHIVES+'/manifest.json']);review=doc(NEW+'/build-review.json',PINS[NEW+'/build-review.json'])
    result=validate_metadata(old,native,archives,review)
    for n,h in PINS.items():read(n,h)
    replay=doc(p.REPLAY+'/manifest.json',p.PINS[p.REPLAY+'/manifest.json']);rr=doc(p.REPLAY+'/build-review.json',p.PINS[p.REPLAY+'/build-review.json'])
    pair=p.validate_metadata(native,replay,rr)
    read(p.REPLAY+'/service-build-inputs.squashfs',p.PINS[p.REPLAY+'/service-build-inputs.squashfs'])
    v.require(rr.get('image_sha256')==p.PINS[p.REPLAY+'/service-build-inputs.squashfs'] and rr.get('manifest_sha256')==p.PINS[p.REPLAY+'/manifest.json'],'REPLAY_REVIEW_BINDING_REQUIRED')
    for sources in (native['input_sha256'],replay['input_sha256'],rr['input_sha256']):
        for n,h in sources.items():read(n,h)
    for n,h in list(pins.items()):read(n,h)
    return dict(title='I_Mortal native retirement image and replay integrity',**result,pair=pair,input_sha256=pins,image_integrity_consistent=True,pair_integrity_consistent=True,production_installation_allowed=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)

if __name__=='__main__':raise SystemExit('FIXED_OPERATOR_RUNNER_REQUIRED; no signing or deployment API')
