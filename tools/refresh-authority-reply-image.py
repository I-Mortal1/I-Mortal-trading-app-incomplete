"""I_Mortal fixed native reply image renewal, never runtime admission."""
import argparse,hashlib,importlib.util,json,os,re,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE='artifacts/I_Mortal-hardened-runtime-image-20261106-review'
IMAGE='c84c7066fe3a4765d63723a1db585bbfea67d839bbc91a1bb5ee395a1cad63d3'
MANIFEST='10aaf8a4befed266a534227947928aa7f8aac78cf0ab378de22c22de7a7e2eee'
PREFIX='components/tee-secret-runtime/'
DRIFT={PREFIX+'control_authority_reply.c',PREFIX+'control_authority_reply.h'}
HELPER='tools/release-hardening/assemble_receiver_roots.py'
HELPER_SHA='fcf58c0beea2f04e1265c624e7153537afcc0081b89dc9f98788cb10e990d2ce'
EVIDENCE='artifacts/I_Mortal-authority-reply-boundary-20261106'
def validate_revision(old,new):
    valid=lambda d:type(d) is dict and 1<=len(d)<=2048 and all(type(n) is str and type(h) is str and re.fullmatch('[a-f0-9]{64}',h) for n,h in d.items())
    if not valid(old) or not valid(new) or set(old)!=set(new) or {n for n in old if old[n]!=new[n]}!=DRIFT:raise ValueError('EXACT_NATIVE_REPLY_REVISION_REQUIRED')
def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    output=output.absolute()
    if os.name!='posix' or os.geteuid()==0 or output.exists() or output.is_symlink() or output.parent.resolve()!=output.parent or not output.is_relative_to(ROOT/'artifacts'):raise ValueError('FRESH_NONROOT_OUTPUT_REQUIRED')
    if hashlib.sha256((ROOT/HELPER).read_bytes()).hexdigest()!=HELPER_SHA:raise ValueError('PINNED_HELPER_REQUIRED')
    spec=importlib.util.spec_from_file_location('I_Mortal_reply_image',ROOT/HELPER);b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
    inputs={}
    def pin(n,h=None):
        p=Path(n)
        if p.is_absolute() or '..' in p.parts or '\\' in n or ':' in n:raise ValueError('PUBLIC_RELATIVE_INPUT_REQUIRED')
        raw=b.read(ROOT/n);actual=b.sha(raw)
        if h is not None and actual!=h or n in inputs and inputs[n]!=actual:raise ValueError('INPUT_CHANGED')
        inputs[n]=actual;return raw
    def doc(n,h=None):return json.loads(pin(n,h))
    def run(args,cwd=None):return subprocess.run(args,cwd=cwd,stdin=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},capture_output=True,check=True,timeout=300,umask=0o022)
    m=doc(BASE+'/manifest.json',MANIFEST);image=pin(BASE+'/receiver-roots.squashfs',IMAGE)
    if len(m['files'])!=1157 or m['production_entrypoint'] is not None or any(m[k] is not False for k in ('production_ready','live_signing_enabled','release_approved','full_identifier_obfuscation')):raise ValueError('DISABLED_BASE_REQUIRED')
    current={n:b.sha(b.read(ROOT/n)) for n in m['input_sha256']};validate_revision(m['input_sha256'],current)
    for n,h in current.items():pin(n,h)
    evidence=doc(EVIDENCE+'/review.json')
    if evidence['original_regression_reproduced'] is not True or evidence['boundary_groups']!=6 or evidence['socket_cases']!=20 or evidence['private_signing_fixtures_used'] is not False:raise ValueError('PUBLIC_REGRESSION_REQUIRED')
    for n,h in evidence['input_sha256'].items():pin(n,h)
    for n in DRIFT:pin(EVIDENCE+'/original/'+Path(n).name,m['input_sha256'][n])
    pin(HELPER,HELPER_SHA);pin('tools/refresh-authority-reply-image.py')
    base=ROOT/PREFIX
    flags=['-I.','-I'+str(base),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(base)+'=/src']
    with tempfile.TemporaryDirectory(prefix='I_Mortal-reply-image-') as directory:
        tmp=Path(directory);old=tmp/'old.squashfs';old.write_bytes(image);unpacked=tmp/'old'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(old)]);b.tree(unpacked,m['files'],m['empty_directories'])
        original=tmp/'baseline.o';run(['/usr/bin/cc',*flags,'-c','control_authority_reply.c','-o',str(original)],cwd=ROOT/EVIDENCE/'original')
        objects=[]
        for i in range(2):
            obj=tmp/(str(i)+'.o');run(['/usr/bin/cc',*flags,'-fanalyzer','-c','control_authority_reply.c','-o',str(obj)],cwd=base);objects.append(b.read(obj))
        if objects[0]!=objects[1]:raise ValueError('REPRODUCIBLE_OBJECT_REQUIRED')
        entries={n:(unpacked/n,row['sha256']) for n,row in m['files'].items()};changed=[];archive_reviews=[]
        for n in m['files']:
            if not n.startswith('build-inputs/native/') or not n.endswith('.a'):continue
            members=run(['/usr/bin/ar','t',str(unpacked/n)]).stdout.decode().splitlines()
            if len(members)!=len(set(members)) or any(Path(s).name!=s for s in members):raise ValueError('UNIQUE_FLAT_ARCHIVE_MEMBERS_REQUIRED')
            matches=[s for s in members if s in ('control_authority_reply.o','control_authority_reply.c.o')]
            if not matches:continue
            if len(matches)!=1:raise ValueError('ONE_REPLY_MEMBER_REQUIRED')
            member=matches[0]
            prior=run(['/usr/bin/ar','p',str(unpacked/n),member]).stdout
            if prior!=b.read(original):raise ValueError('EXACT_BASELINE_OBJECT_REBUILD_REQUIRED:'+n)
            builds=[]
            for i in range(2):
                work=tmp/(str(len(changed))+'-archive-'+str(i));work.mkdir();archive=work/'updated.a';archive.write_bytes(b.read(unpacked/n));(work/member).write_bytes(objects[i])
                run(['/usr/bin/ar','rcsD',str(archive),member],cwd=work)
                if run(['/usr/bin/ar','t',str(archive)]).stdout.decode().splitlines()!=members:raise ValueError('ARCHIVE_ORDER_CHANGED')
                for s in members:
                    actual=run(['/usr/bin/ar','p',str(archive),s]).stdout
                    expected=objects[i] if s==member else run(['/usr/bin/ar','p',str(unpacked/n),s]).stdout
                    if actual!=expected:raise ValueError('EXACT_MEMBER_REPLACEMENT_REQUIRED')
                builds.append(archive)
            if b.read(builds[0])!=b.read(builds[1]):raise ValueError('REPRODUCIBLE_ARCHIVE_REQUIRED')
            entries[n]=(builds[0],b.sha(b.read(builds[0])));changed.append(n)
            archive_reviews.append(dict(path=n,members=len(members),changed_member=member,unchanged_members=len(members)-1,two_archive_builds_identical=True,baseline_member_rebuilt_exactly=True))
        if not changed:raise ValueError('PACKAGED_REPLY_IMPLEMENTATION_REQUIRED')
        stage=tmp/'stage';rows=b.stage(entries,stage,m['empty_directories'])
        if [n for n in rows if rows[n]!=m['files'][n]]!=changed:raise ValueError('EXACT_ARCHIVE_CHANGES_REQUIRED')
        output.mkdir(mode=0o700);images=[output/'receiver-roots.squashfs',tmp/'second.squashfs']
        for path in images:run(['/usr/bin/mksquashfs',str(stage),str(path),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'])
        if b.read(images[0])!=b.read(images[1]):raise ValueError('REPRODUCIBLE_IMAGE_REQUIRED')
        for i,path in enumerate(images):
            dest=tmp/('readback-'+str(i));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(path)]);b.tree(dest,rows,m['empty_directories'])
        for n,h in inputs.items():b.pinned(ROOT/n,h)
        roles={k:(dict(v,sha256=rows[v['path']]['sha256']) if v['path'] in changed else v) for k,v in m['required_roles'].items()}
        updated=dict(m,files=rows,required_roles=roles,input_sha256=inputs)
        (output/'manifest.json').write_text(json.dumps(updated,indent=2)+'\n')
        report=dict(title='I_Mortal native reply boundary runtime image candidate',files_verified=1157,unchanged_files_verified=1157-len(changed),changed_files=changed,archive_reviews=archive_reviews,two_archives_identical=True,two_images_identical=True,two_full_readbacks_verified=True,image_sha256=b.sha(b.read(images[0])),manifest_sha256=b.sha(b.read(output/'manifest.json')),input_sha256=inputs,production_entrypoint=None,production_launcher_linked=False,contained_runtime_execution_accepted=False,full_transport_qualification_renewed=False,selected_for_rollout=False,installed=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('input_sha256','archive_reviews')}))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);build(p.parse_args().output)
