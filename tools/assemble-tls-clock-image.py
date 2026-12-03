"""I_Mortal TLS clock enclosing dependency-input image, never runtime admission."""
import argparse,hashlib,importlib.util,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE='artifacts/I_Mortal-authority-reply-runtime-image-20261106-review'
BASE_IMAGE='91438e2f505be2a1721d811adaa5a22b307e8236e9de89f17a41e08550742f00'
BASE_MANIFEST='261ed455378df7898c9c5353622354e53e91b515d3ff9299f37ac62992c067f3'
CLOSURE='artifacts/I_Mortal-tls-clock-closure-20261106/authority-closure'
CLOSURE_IMAGE='6d84644a8ce5d749619fb7895bae01b23d02c49e00082bb6ecc522ffeb1ba469'
CLOSURE_MANIFEST='9518df59bdf40e631c7766cbd1b4f47aca6f2498db9d77fda90bc1160be86257'
HELPER='tools/release-hardening/assemble_receiver_roots.py'
HELPER_SHA='fcf58c0beea2f04e1265c624e7153537afcc0081b89dc9f98788cb10e990d2ce'
DRIFT={'components/tee-channel/server_session.go','components/tee-channel/server_handshake_budget.go','components/provider-bridge-authority/network.go','components/provider-bridge-authority/control_host_network_frame.go'}
LEGACY='build-inputs/go/linux-amd64-authority.review-only.a'
AUTHORITY='imortal.local/provider-bridge-authority'
CHANNEL='imortal.local/tee-channel'
PREFIX='build-inputs/go/linux-amd64/'
def validate_revision(old,new):
    valid=lambda d:type(d) is dict and 1<=len(d)<=2048 and all(type(n) is str and type(h) is str and re.fullmatch('[a-f0-9]{64}',h) for n,h in d.items())
    if not valid(old) or not valid(new) or set(old)!=set(new) or {n for n in old if old[n]!=new[n]}!=DRIFT:raise ValueError('EXACT_TLS_CLOCK_REVISION_REQUIRED')
def validate_closure(m):
    if m.get('protocol')!='imortal-authority-go-build-input-v1' or m.get('target')!='linux-amd64-v1-cgo0' or m.get('compiler_intrinsics')!=['unsafe']:raise ValueError('EXACT_AUTHORITY_CLOSURE_REQUIRED')
    packages=m.get('packages');files=m.get('files')
    if type(packages) is not dict or type(files) is not dict or len(packages)!=193 or len(files)!=193 or not {AUTHORITY,CHANNEL}<=set(packages):raise ValueError('EXACT_DEPENDENCY_COUNT_REQUIRED')
    if set(files)!={PREFIX+n+'.a' for n in packages}:raise ValueError('EXACT_ARCHIVE_PATHS_REQUIRED')
    for n,row in packages.items():
        if not re.fullmatch('[A-Za-z0-9_./-]+',n) or any(s in ('','..','.') for s in n.split('/')):raise ValueError('CANONICAL_PACKAGE_REQUIRED')
        if type(row) is not dict or not re.fullmatch('[a-f0-9]{64}',row.get('sha256','')) or files[PREFIX+n+'.a'].get('sha256')!=row['sha256']:raise ValueError('ARCHIVE_BINDING_REQUIRED')
        imports=row.get('imports')
        if type(imports) is not list or len(imports)>256 or any(type(i) is not str or i not in packages and i!='unsafe' for i in imports) or len(set(imports))!=len(imports):raise ValueError('CLOSED_IMPORT_GRAPH_REQUIRED')
def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    output=output.absolute()
    if os.name!='posix' or os.geteuid()==0 or output.exists() or output.is_symlink() or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts'):raise ValueError('FRESH_NONROOT_OUTPUT_REQUIRED')
    if hashlib.sha256((ROOT/HELPER).read_bytes()).hexdigest()!=HELPER_SHA:raise ValueError('PINNED_HELPER_REQUIRED')
    s=importlib.util.spec_from_file_location('I_Mortal_closure_image',ROOT/HELPER);b=importlib.util.module_from_spec(s);s.loader.exec_module(b);inputs={}
    def pin(n,h=None):
        p=Path(n)
        if p.is_absolute() or '..' in p.parts or '\\' in n or ':' in n:raise ValueError('PUBLIC_RELATIVE_INPUT_REQUIRED')
        raw=b.read(ROOT/n);actual=b.sha(raw)
        if h is not None and actual!=h or n in inputs and inputs[n]!=actual:raise ValueError('INPUT_CHANGED')
        inputs[n]=actual;return raw
    def doc(n,h=None):return json.loads(pin(n,h))
    def run(args):return subprocess.run(args,stdin=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},capture_output=True,check=True,timeout=300,umask=0o022)
    old=doc(BASE+'/manifest.json',BASE_MANIFEST);old_image=pin(BASE+'/receiver-roots.squashfs',BASE_IMAGE)
    if old['protocol']!='imortal-receiver-multi-root-candidate-v1' or len(old['files'])!=1157:raise ValueError('EXACT_V1_BASE_REQUIRED')
    current={n:b.sha(b.read(ROOT/n)) for n in old['input_sha256']};validate_revision(old['input_sha256'],current)
    for n,h in current.items():pin(n,h)
    closure=doc(CLOSURE+'/manifest.json',CLOSURE_MANIFEST);closure_image=pin(CLOSURE+'/authority-build-inputs.squashfs',CLOSURE_IMAGE);validate_closure(closure)
    for m in (old,closure):
        if m['production_entrypoint'] is not None or any(m[k] is not False for k in ('production_ready','live_signing_enabled','full_identifier_obfuscation')):raise ValueError('DISABLED_INPUTS_REQUIRED')
    for n,h in closure['input_sha256'].items():pin(n,h)
    review=doc(CLOSURE+'/build-review.json')
    if review['image_sha256']!=CLOSURE_IMAGE or review['manifest_sha256']!=CLOSURE_MANIFEST or any(review[k] is not True for k in ('two_fresh_cache_compilations','all_dependency_archives_reproducible','two_images_identical','two_full_readbacks_verified')) or review['extracted_archive_public_denial_runs']!=2:raise ValueError('COMPLETE_CLOSURE_READBACK_REQUIRED')
    for n in (HELPER,'tools/assemble-tls-clock-image.py'):pin(n)
    with tempfile.TemporaryDirectory(prefix='I_Mortal-enclosing-closure-') as directory:
        tmp=Path(directory)
        for label,raw,m in (('base',old_image,old),('closure',closure_image,closure)):
            image=tmp/(label+'.squashfs');image.write_bytes(raw);dest=tmp/label
            run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(image)]);b.tree(dest,m['files'],m.get('empty_directories',()))
        if set(old['files'])&set(closure['files']):raise ValueError('NO_OVERLAPPING_DEPENDENCY_PATHS_REQUIRED')
        entries={n:(tmp/'base'/n,row['sha256']) for n,row in old['files'].items()}
        for n,row in closure['files'].items():entries[n]=(tmp/'closure'/n,row['sha256'])
        entries[LEGACY]=(tmp/'closure'/(PREFIX+AUTHORITY+'.a'),closure['packages'][AUTHORITY]['sha256'])
        stage=tmp/'stage';files=b.stage(entries,stage,old['empty_directories'])
        if len(files)!=1350 or [n for n in old['files'] if files[n]!=old['files'][n]]!=[LEGACY]:raise ValueError('EXACT_V2_FILE_DELTA_REQUIRED')
        output.mkdir(mode=0o700);images=[output/'receiver-roots.squashfs',tmp/'second.squashfs']
        for image in images:run(['/usr/bin/mksquashfs',str(stage),str(image),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'])
        if b.read(images[0])!=b.read(images[1]):raise ValueError('REPRODUCIBLE_IMAGE_REQUIRED')
        for i,image in enumerate(images):
            dest=tmp/('readback-'+str(i));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(image)]);b.tree(dest,files,old['empty_directories'])
        for n,h in inputs.items():b.pinned(ROOT/n,h)
        roles=dict(old['required_roles']);roles['go_authority_build_archive']=dict(path=LEGACY,sha256=files[LEGACY]['sha256']);roles['go_channel_dependency_archive']=dict(path=PREFIX+CHANNEL+'.a',sha256=closure['packages'][CHANNEL]['sha256'])
        graph=dict(packages=closure['packages'],compiler_intrinsics=['unsafe'],source_manifest_sha256=CLOSURE_MANIFEST,source_image_sha256=CLOSURE_IMAGE,entry_package=AUTHORITY)
        manifest=dict(old,protocol='imortal-receiver-multi-root-candidate-v2',files=files,required_roles=roles,input_sha256=inputs,go_authority_dependency_closure=graph)
        (output/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
        report=dict(title='I_Mortal TLS clock enclosing dependency image',files_verified=1350,preserved_base_files=1156,changed_base_files=[LEGACY],added_dependency_archives=193,two_images_identical=True,two_full_readbacks_verified=True,image_sha256=b.sha(b.read(images[0])),manifest_sha256=b.sha(b.read(output/'manifest.json')),input_sha256=inputs,legacy_v1_verifier_compatible=False,installed=False,selected_for_rollout=False,production_entrypoint=None,contained_runtime_execution_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='input_sha256'}))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);build(p.parse_args().output)

