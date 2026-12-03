"""I_Mortal TLS clock V2 image integrity; no deployment, admission or signing."""
import hashlib,json,os,re,stat
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[2]
NEW='artifacts/I_Mortal-tls-clock-runtime-v2-20261106-review'
BASE='artifacts/I_Mortal-authority-reply-runtime-image-20261106-review'
CLOSURE='artifacts/I_Mortal-tls-clock-closure-20261106/authority-closure'
PINS={NEW+'/manifest.json':'2e55d26335d405710e4c588950e9df8c075da071d78b155d02149fa870408c63',NEW+'/receiver-roots.squashfs':'ff46463250e486c92522a429695fa8a564dfd0c63005c274390777020bba17d1',NEW+'/build-review.json':'cd91f532e3c53eda336528c5bd59654cebe3747ed6d52c00a18d3d2cf28e24c0',BASE+'/manifest.json':'261ed455378df7898c9c5353622354e53e91b515d3ff9299f37ac62992c067f3',CLOSURE+'/manifest.json':'9518df59bdf40e631c7766cbd1b4f47aca6f2498db9d77fda90bc1160be86257'}
AUTHORITY='imortal.local/provider-bridge-authority';CHANNEL='imortal.local/tee-channel';PREFIX='build-inputs/go/linux-amd64/';LEGACY='build-inputs/go/linux-amd64-authority.review-only.a';SOURCE='components/tee-channel/server_session.go'
class Denied(ValueError):pass
def require(value,code):
    if not value:raise Denied(code)
def exact_hash(h):return type(h) is str and re.fullmatch('[a-f0-9]{64}',h) is not None
def public_path(root,name):
    require(type(name) is str and 0<len(name)<=2048 and not any(ord(c)<32 or ord(c)==127 for c in name) and '\\' not in name and ':' not in name,'PUBLIC_PATH_REQUIRED')
    p=PurePosixPath(name)
    require(not p.is_absolute() and str(p)==name and '..' not in p.parts and bool(p.parts) and p.parts[0] in ('artifacts','components','tools','scripts','deployment'),'PUBLIC_PATH_REQUIRED')
    require(not any(s.lower() in ('.git','credentials','secrets','private-review','protected security','id_rsa','id_ed25519') or s.lower().startswith('.env') or s.lower().endswith(('.key','.p12','.pfx')) for s in p.parts),'PUBLIC_PATH_REQUIRED')
    result=root/name;require(result.resolve()==result,'CANONICAL_PATH_REQUIRED');return result
def read_public(root,name,expected=None,maximum=128*1024*1024):
    p=public_path(root,name);before=p.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=maximum,'BOUNDED_REGULAR_FILE_REQUIRED')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink,s.st_mode)
    cross=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_nlink,s.st_mode)
    fd=os.open(p,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0))
    try:
        opened=os.fstat(fd);require(cross(before)==cross(opened) and stat.S_ISREG(opened.st_mode),'OPEN_IDENTITY_CHANGED')
        with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(maximum+1)
        require(len(raw)==before.st_size and identity(opened)==identity(os.fstat(fd)) and identity(before)==identity(p.stat()) and p.resolve()==p,'INPUT_CHANGED')
    finally:os.close(fd)
    digest=hashlib.sha256(raw).hexdigest();require(expected is None or exact_hash(expected) and digest==expected,'INPUT_HASH_MISMATCH');return raw,digest
def document(raw):
    def pairs(items):
        out={}
        for k,v in items:require(k not in out,'DUPLICATE_FIELD');out[k]=v
        return out
    try:value=json.loads(raw.decode('utf-8-sig'),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(Denied('NONFINITE_JSON')))
    except (UnicodeError,json.JSONDecodeError) as e:raise Denied('JSON_REQUIRED') from e
    require(type(value) is dict,'OBJECT_REQUIRED');return value
def disabled(m):
    require(all(m.get(k) is False for k in ('production_ready','live_signing_enabled','full_identifier_obfuscation')) and 'production_entrypoint' in m and m['production_entrypoint'] is None,'DISABLED_INPUT_REQUIRED')
def files(m,count):
    rows=m.get('files');require(type(rows) is dict and len(rows)==count,'EXACT_FILE_COUNT_REQUIRED')
    for n,r in rows.items():
        public_path(Path('/').resolve(),'artifacts/'+n)
        require(type(r) is dict and set(r)=={'sha256','size','mode'} and exact_hash(r['sha256']) and type(r['size']) is int and r['size']>=0 and type(r['mode']) is int and r['mode'] in (0o444,0o555),'EXACT_FILE_ROW_REQUIRED')
    return rows
def validate_metadata(base,closure,native):
    for m in (base,closure,native):disabled(m)
    require(base.get('protocol')=='imortal-receiver-multi-root-candidate-v1' and native.get('protocol')=='imortal-receiver-multi-root-candidate-v2' and closure.get('protocol')=='imortal-authority-go-build-input-v1' and closure.get('target')=='linux-amd64-v1-cgo0','EXACT_V2_PROTOCOL_REQUIRED')
    old=files(base,1157);deps=files(closure,193);new=files(native,1350)
    require(set(native)==set(base)|{'go_authority_dependency_closure'} and all(native[k]==base[k] for k in base if k not in ('protocol','files','required_roles','input_sha256')),'EXACT_MANIFEST_FIELD_REVISION_REQUIRED')
    require(set(old)<=set(new) and set(new)-set(old)==set(deps) and not set(old)&set(deps),'EXACT_ADDITION_SET_REQUIRED')
    require([n for n in old if old[n]!=new[n]]==[LEGACY] and all(new[n]==row for n,row in deps.items()),'EXACT_FILE_DELTA_REQUIRED')
    graph=native.get('go_authority_dependency_closure');require(type(graph) is dict and set(graph)=={'packages','compiler_intrinsics','source_manifest_sha256','source_image_sha256','entry_package'},'EXACT_GRAPH_FIELDS_REQUIRED')
    packages=graph['packages'];require(type(packages) is dict and len(packages)==193 and packages==closure.get('packages') and {AUTHORITY,CHANNEL}<=set(packages),'EXACT_GRAPH_REQUIRED')
    require(graph['entry_package']==AUTHORITY and graph['compiler_intrinsics']==closure.get('compiler_intrinsics')==['unsafe'] and graph['source_manifest_sha256']==PINS[CLOSURE+'/manifest.json'] and graph['source_image_sha256']=='6d84644a8ce5d749619fb7895bae01b23d02c49e00082bb6ecc522ffeb1ba469','GRAPH_IDENTITY_REQUIRED')
    require(set(deps)=={PREFIX+n+'.a' for n in packages},'EXACT_ARCHIVE_SET_REQUIRED')
    for name,row in packages.items():
        require(type(name) is str and re.fullmatch('[A-Za-z0-9_./-]+',name) is not None and not any(p in ('','..','.') for p in name.split('/')),'CANONICAL_PACKAGE_REQUIRED')
        require(type(row) is dict and set(row)=={'sha256','imports','standard'} and type(row['standard']) is bool and exact_hash(row['sha256']) and row['sha256']==deps[PREFIX+name+'.a']['sha256'],'EXACT_PACKAGE_ROW_REQUIRED')
        imports=row['imports'];require(type(imports) is list and len(imports)<=256 and all(type(n) is str and (n in packages or n=='unsafe') for n in imports) and len(imports)==len(set(imports)),'CLOSED_IMPORT_GRAPH_REQUIRED')
    visiting=set();seen=set()
    def walk(n):
        if n=='unsafe' or n in seen:return
        require(n not in visiting,'IMPORT_CYCLE_DENIED');visiting.add(n)
        for other in packages[n]['imports']:walk(other)
        visiting.remove(n);seen.add(n)
    for n in packages:walk(n)
    require(new[LEGACY]==deps[PREFIX+AUTHORITY+'.a'],'COMPATIBILITY_ARCHIVE_MISMATCH')
    expected=dict(base['required_roles']);expected['go_authority_build_archive']=dict(path=LEGACY,sha256=new[LEGACY]['sha256']);expected['go_channel_dependency_archive']=dict(path=PREFIX+CHANNEL+'.a',sha256=packages[CHANNEL]['sha256'])
    require(native.get('required_roles')==expected,'EXACT_ROLE_BINDINGS_REQUIRED')
    a=base.get('input_sha256');c=closure.get('input_sha256');n=native.get('input_sha256')
    require(all(type(v) is dict and 1<=len(v)<=2048 and all(type(k) is str and exact_hash(h) for k,h in v.items()) for v in (a,c,n)),'SOURCE_HASH_MAPS_REQUIRED')
    require('components/provider-bridge-authority/network_tls_clock.go' in c,'TLS_CLOCK_SOURCE_REQUIRED')
    require(set(a)<=set(n) and {k for k in a if a[k]!=n[k]}=={SOURCE,'components/tee-channel/server_handshake_budget.go','components/provider-bridge-authority/network.go','components/provider-bridge-authority/control_host_network_frame.go'} and all(n.get(k)==h for k,h in c.items()),'EXACT_SOURCE_REVISION_REQUIRED')
    extras={BASE+'/manifest.json',BASE+'/receiver-roots.squashfs',CLOSURE+'/manifest.json',CLOSURE+'/authority-build-inputs.squashfs',CLOSURE+'/build-review.json','tools/assemble-tls-clock-image.py'}
    require(set(n)==set(a)|set(c)|extras,'EXACT_SOURCE_SET_REQUIRED')
    require(native.get('release_approved') is False,'RELEASE_DENIED_REQUIRED')
    return dict(files_verified=1350,preserved_base_files=1156,dependency_archives=193)
def validate(root=ROOT):
    root=Path(root).resolve();pins={}
    def read(n,h=None,maximum=128*1024*1024):
        raw,digest=read_public(root,n,h,maximum);require(n not in pins or pins[n]==digest,'INPUT_CHANGED');pins[n]=digest;return raw
    def doc(n):return document(read(n,PINS.get(n),2*1024*1024))
    base=doc(BASE+'/manifest.json');closure=doc(CLOSURE+'/manifest.json');native=doc(NEW+'/manifest.json');review=doc(NEW+'/build-review.json')
    read(NEW+'/receiver-roots.squashfs',PINS[NEW+'/receiver-roots.squashfs']);result=validate_metadata(base,closure,native)
    disabled(review)
    require(review.get('image_sha256')==PINS[NEW+'/receiver-roots.squashfs'] and review.get('manifest_sha256')==PINS[NEW+'/manifest.json'] and review.get('input_sha256')==native['input_sha256'],'BUILD_REVIEW_BINDING_REQUIRED')
    require(review.get('files_verified')==1350 and review.get('preserved_base_files')==1156 and review.get('added_dependency_archives')==193 and review.get('changed_base_files')==[LEGACY] and review.get('two_images_identical') is True and review.get('two_full_readbacks_verified') is True,'EXACT_BUILD_EVIDENCE_REQUIRED')
    require(review.get('installed') is False and review.get('selected_for_rollout') is False and review.get('contained_runtime_execution_accepted') is False and review.get('all_five_platforms_accepted') is False,'PENDING_ONLY_REQUIRED')
    for n,h in native['input_sha256'].items():read(n,h)
    for n,h in list(pins.items()):read(n,h)
    return dict(title='I_Mortal V2 fixed image offline integrity',**result,input_sha256=pins,image_integrity_consistent=True,live_hardware_or_containment_verified=False,production_installation_allowed=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
if __name__=='__main__':raise SystemExit('USE_FIXED_OPERATOR_EVIDENCE_RUNNER; no deployment or signing interface')

