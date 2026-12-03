"""Fresh immutable BUILD INPUTS only; no executable adapter or activation."""
import argparse,importlib.util,json,os,stat,subprocess,tempfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('authority_composition_base',Path(__file__).with_name('assemble_composition_candidate.py'))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c);b=c.b;ROOT=b.ROOT
NATIVE='build-inputs/native/control-authority-complete.a'
GO='build-inputs/go/linux-amd64-authority.review-only.a'
MODULES=c.MODULES+['control_host.c','control_host_main.c','control_exec.c','receiver_root_policy.c','control_approval.c','control_admission.c','control_observation.c','control_config_measurement.c','control_executable_measurement.c','control_local_measurements.c']
def validate_base(plan,manifest):
    if any(plan.get(k) is not False for k in ('enabled','production_ready','live_signing_enabled','credential_enrollment_enabled')):raise ValueError('DISABLED_BASE_REQUIRED')
    if manifest.get('protocol')!='imortal-receiver-multi-root-candidate-v1' or len(manifest.get('files',{}))!=1151 or manifest.get('production_entrypoint') is not None or manifest.get('release_approved') is not False or manifest.get('production_ready') is not False or manifest.get('live_signing_enabled') is not False or set(manifest.get('required_roles',{}))!=set(b.ROLES)|{'native_guardian_archive','native_control_composition_archive','compiled_principal_hold'} or NATIVE in manifest['files'] or GO in manifest['files']:raise ValueError('EXACT_UNAPPROVED_BASE_REQUIRED')
def validate_members(members):
    expected={n+'.o' for n in MODULES}
    if len(members)!=42 or set(members)!=expected:raise ValueError('EXACT_PRODUCTION_MEMBERS_REQUIRED')
def check_tree(root,rows,empty):
    try:b.tree(root,rows,empty)
    except ValueError:
        details=[]
        for path in root.rglob('*'):
            if path.is_file():
                n=path.relative_to(root).as_posix();st=path.stat();actual={'sha256':b.sha(b.read(path)),'size':st.st_size,'mode':stat.S_IMODE(st.st_mode)}
                if n not in rows or actual!=rows[n]:details.append({'path':n,'actual':actual,'expected':rows.get(n)})
        raise ValueError('EXACT_READBACK_FAILED:'+json.dumps(details[:3]))
def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_REQUIRED')
    output=Path(output)
    if not output.is_absolute() or output.resolve()!=output or not output.is_relative_to(ROOT/'artifacts') or output.exists() or not output.parent.is_dir():raise ValueError('FRESH_OUTPUT_REQUIRED')
    inputs={};env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};base=ROOT/'components/tee-secret-runtime'
    def pin(n,h=None):
        relative=Path(n)
        if relative.is_absolute() or relative.as_posix()!=n or '..' in relative.parts:raise ValueError('RELATIVE_INPUT_REQUIRED')
        raw=b.read(ROOT/n);actual=b.sha(raw)
        if h is not None and h!=actual:raise ValueError('INPUT_PIN_MISMATCH:'+n)
        if n in inputs and inputs[n]!=actual:raise ValueError('INPUT_CHANGED')
        inputs[n]=actual;return raw
    def doc(n,h=None):return json.loads(pin(n,h))
    def run(args,timeout=180,cwd=None):return subprocess.run(args,cwd=cwd,env=env,capture_output=True,check=True,timeout=timeout,umask=0o022, stdin=subprocess.DEVNULL, close_fds=True)
    for script in ['assemble_receiver_roots.py','assemble_composition_candidate.py','assemble_authority_candidate.py']:pin('tools/release-hardening/'+script)
    plan=doc('deployment/production-completion/control-host-entry.pending.json');manifest=doc(plan['manifest'],plan['manifest_sha256']);validate_base(plan,manifest);image=pin(plan['candidate'],plan['image_sha256'])
    for name in ['control-host-entry','control-host-approval','control-admission-digest','control-local-measurements','control-host-current-gate']:
        report=doc('artifacts/'+name+'-20261102/review.json')
        if report.get('production_ready') is not False or report.get('live_signing_enabled') is not False:raise ValueError('NO_ACTIVATION_FROM_REPORT')
        for n,h in report['source_sha256'].items():pin(n if n.startswith(('components/','tools/')) else 'components/tee-secret-runtime/'+n,h)
    go=doc('artifacts/authority-archive-inventory-20261102/review.json');target=go['targets']['linux-amd64']
    if go.get('production_ready') is not False or go.get('live_signing_enabled') is not False or target.get('archive_is_executable') is not False or target.get('identifier_obfuscation') is not False:raise ValueError('UNAPPROVED_LIBRARY_ONLY')
    for n,row in target['first_party_files'].items():pin(n,row['sha256'])
    library=pin('artifacts/authority-archive-inventory-20261102/linux-amd64.review-only.a',target['archive_sha256'])
    with tempfile.TemporaryDirectory(prefix='imortal-authority-candidate-') as tmp:
        tmp=Path(tmp);old=tmp/'base.squashfs';old.write_bytes(image);unpacked=tmp/'base'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(old)]);check_tree(unpacked,manifest['files'],manifest['empty_directories'])
        flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(base)+'=/src'];objects=[]
        for n in MODULES:
            dependencies=run(['/usr/bin/cc','-I.','-MM',n],cwd=base).stdout.decode().replace(chr(92)+chr(10),' ').split(':',1)[1].split()
            for dep in dependencies:
                if Path(dep).name!=dep or Path(dep).suffix not in ('.c','.h'):raise ValueError('LOCAL_SOURCE_CLOSURE_REQUIRED')
                pin('components/tee-secret-runtime/'+dep)
            obj=tmp/(n+'.o');run(['/usr/bin/cc',*flags,'-c',n,'-o',str(obj)],cwd=base);objects.append(str(obj))
        archives=[]
        for i in range(2):
            archive=tmp/(str(i)+'.a');run(['/usr/bin/ar','rcsD',str(archive),*objects]);archives.append(archive)
        native=b.read(archives[0]);assert native==b.read(archives[1]);validate_members(run(['/usr/bin/ar','t',str(archives[0])]).stdout.decode().splitlines())
        # No real adapter supplied: the complete production closure must NOT link.
        link=subprocess.run(['/usr/bin/cc','-Wl,--whole-archive',str(archives[0]),'-Wl,--no-whole-archive','-lcrypto','-pthread','-o',str(tmp/'must-not-link')],env=env,capture_output=True, stdin=subprocess.DEVNULL, close_fds=True, timeout=60)
        if link.returncode==0 or b'imortal_control_host_enroll' not in link.stderr:raise ValueError('MANDATORY_ADAPTER_LINK_DENIAL_REQUIRED')
        entries={n:(unpacked/n,row['sha256']) for n,row in manifest['files'].items()};go_file=tmp/'authority.a';go_file.write_bytes(library)
        b.add(entries,NATIVE,archives[0],b.sha(native));b.add(entries,GO,go_file,b.sha(library));staged=tmp/'staged';rows=b.stage(entries,staged,manifest['empty_directories'])
        assert len(rows)==1153 and all(rows[n]==row for n,row in manifest['files'].items());output.mkdir(mode=0o700)
        command=['/usr/bin/mksquashfs',str(staged),str(output/'receiver-roots.squashfs'),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress']
        run(command,300);command[2]=str(tmp/'second.squashfs');run(command,300);result=b.read(output/'receiver-roots.squashfs');assert result==b.read(tmp/'second.squashfs')
        for i,snapshot in enumerate([output/'receiver-roots.squashfs',tmp/'second.squashfs']):
            dest=tmp/('readback-'+str(i));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(snapshot)]);check_tree(dest,rows,manifest['empty_directories']);validate_members(run(['/usr/bin/ar','t',str(dest/NATIVE)]).stdout.decode().splitlines())
        for n,h in inputs.items():b.pinned(ROOT/n,h)
        updated=dict(manifest);updated['files']=rows;updated['required_roles']=dict(manifest['required_roles'],native_authority_build_archive={'path':NATIVE,'sha256':b.sha(native)},go_authority_build_archive={'path':GO,'sha256':b.sha(library)})
        for n,h in inputs.items():
            if n in manifest['input_sha256'] and manifest['input_sha256'][n]!=h:raise ValueError('OLD_INPUT_CHANGED')
        updated['input_sha256']=dict(manifest['input_sha256'],**inputs);(output/'manifest.json').write_text(json.dumps(updated,indent=2)+'\n')
        review=dict(scope='immutable-authority-build-inputs-not-running-service',files_verified=1153,old_files_preserved=1151,new_files=2,native_modules=42,mandatory_missing_adapter_link_denied=True,two_archive_encodings_match=True,two_images_match=True,two_full_readbacks_verified=True,native_archive_sha256=b.sha(native),go_archive_sha256=b.sha(library),image_sha256=b.sha(result),manifest_sha256=b.sha(b.read(output/'manifest.json')),input_sha256=inputs,operator_or_fixture_files_added=False,production_launcher_linked=False,archive_is_executable=False,dependencies_of_go_library_packaged=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,credential_enrollment_enabled=False)
        (output/'build-review.json').write_text(json.dumps(review,indent=2)+'\n');return review
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();r=build(args.output);print(json.dumps({k:v for k,v in r.items() if k!='input_sha256'}))
