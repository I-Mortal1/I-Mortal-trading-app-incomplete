"""Fresh immutable V2 BUILD INPUTS only, no production adapter/entrypoint/activation."""
import argparse,importlib.util,json,os,re,subprocess,tempfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('v2_build_base',Path(__file__).with_name('assemble_authority_candidate.py'))
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a);b=a.b;ROOT=b.ROOT
NATIVE='build-inputs/native/control-v2-core.a'
BASE='artifacts/authority-build-input-candidate-20261102/candidate'
MODULES=[n+'.c' for n in ['control_exec_v2','control_host_v2','control_host_v2_main','receiver_root_policy','control_startup_v2','control_bootstrap_v2','control_bootstrap_input_v2','control_bootstrap','projection_startup_v2','receiver_projection_bootstrap_v2','receiver_principal_factory_v2','receiver_principal','receiver_control_v2','receiver_control_codec','receiver_lease_v2','receiver_result_ipc_v2','receiver_result','receiver_bundle','receiver_operation','receiver_message','receiver_peers','receiver_peer_idle','provider_admission','registry_receipt','runtime_guard','control_descriptor_v2','control_authority_guarded','control_authority_reply','control_authority_channel','control_approval','filesystem_guard','control_filesystem_v2','control_authority_exchange','control_authority_context','control_nonce_request','control_admission']]
def validate_base(manifest):
    roles=set(b.ROLES)|{'native_guardian_archive','native_control_composition_archive','compiled_principal_hold','native_authority_build_archive','go_authority_build_archive'}
    if (manifest.get('protocol')!='imortal-receiver-multi-root-candidate-v1' or len(manifest.get('files',{}))!=1153 or manifest.get('production_entrypoint') is not None or any(manifest.get(k) is not False for k in ('release_approved','production_ready','live_signing_enabled','complete_runtime_accepted','full_identifier_obfuscation')) or set(manifest.get('required_roles',{}))!=roles or NATIVE in manifest['files']):raise ValueError('EXACT_DISABLED_BASE_REQUIRED')
def validate_members(members):
    if type(members) is not list or len(members)!=len(MODULES) or set(members)!={n+'.o' for n in MODULES}:raise ValueError('EXACT_V2_PRODUCTION_MEMBERS_REQUIRED')
def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_REQUIRED')
    output=Path(output)
    if not output.is_absolute() or output.resolve()!=output or not output.is_relative_to(ROOT/'artifacts') or output.exists() or not output.parent.is_dir():raise ValueError('FRESH_OUTPUT_REQUIRED')
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};inputs={};base=ROOT/'components/tee-secret-runtime'
    def pin(n,h=None):
        path=Path(n)
        if path.is_absolute() or path.as_posix()!=n or '..' in path.parts or any(v.lower() in ('.env','.git','credentials','secrets','private-review','protected security','node_modules') for v in path.parts):raise ValueError('PUBLIC_RELATIVE_INPUT_REQUIRED')
        raw=b.read(ROOT/n);digest=b.sha(raw)
        if h is not None and digest!=h or n in inputs and inputs[n]!=digest:raise ValueError('INPUT_PIN_MISMATCH:'+n)
        inputs[n]=digest;return raw
    def doc(n,h=None):return json.loads(pin(n,h))
    def run(args,cwd=None,timeout=180):return subprocess.run(args,cwd=cwd,env=env,capture_output=True,check=True,timeout=timeout,umask=0o022, stdin=subprocess.DEVNULL, close_fds=True)
    for name in ['assemble_receiver_roots.py','assemble_composition_candidate.py','assemble_authority_candidate.py','assemble_control_v2_candidate.py','test_control_v2_candidate.py']:pin('tools/release-hardening/'+name)
    review=doc(BASE+'/build-review.json')
    if any(review.get(k) is not False for k in ('production_ready','live_signing_enabled','credential_enrollment_enabled','full_identifier_obfuscation')):raise ValueError('UNAPPROVED_BASE_REQUIRED')
    manifest=doc(BASE+'/manifest.json',review['manifest_sha256']);validate_base(manifest);image=pin(BASE+'/receiver-roots.squashfs',review['image_sha256'])
    for n,h in manifest['input_sha256'].items():pin(n,h)
    for name in ['receiver-result-ipc-v2-20261102','receiver-lease-v2-20261102','receiver-control-v2-20261102','receiver-principal-factory-v2-20261102','receiver-projection-bootstrap-v2-20261102','projection-startup-v2-20261102','control-config-v2-20261103','control-startup-v2-20261103','control-host-v2-20261103','control-exec-v2-20261103']:
        report=doc('artifacts/'+name+'/review.json')
        if report.get('production_ready') is not False or report.get('live_signing_enabled') is not False:raise ValueError('SOFTWARE_REPORT_ONLY')
        for n,h in report['source_sha256'].items():pin(n,h)
    for n in MODULES:
        deps=run(['/usr/bin/cc','-I.','-MM',n],cwd=base).stdout.decode().replace(chr(92)+chr(10),' ').split(':',1)[1].split()
        for dep in deps:
            if Path(dep).name!=dep or Path(dep).suffix not in ('.c','.h'):raise ValueError('CLOSED_LOCAL_SOURCE_REQUIRED')
            pin('components/tee-secret-runtime/'+dep)
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(base)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-v2-candidate-') as tmp:
        tmp=Path(tmp);old=tmp/'base.squashfs';old.write_bytes(image);unpacked=tmp/'base'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(old)]);b.tree(unpacked,manifest['files'],manifest['empty_directories'])
        archives=[]
        for iteration in range(2):
            work=tmp/str(iteration);work.mkdir();objects=[]
            for n in MODULES:
                obj=work/(n+'.o');run(['/usr/bin/cc',*flags,'-c',n,'-o',str(obj)],cwd=base);objects.append(str(obj))
            archive=work/'control-v2-core.a';run(['/usr/bin/ar','rcsD',str(archive),*objects]);validate_members(run(['/usr/bin/ar','t',str(archive)]).stdout.decode().splitlines());archives.append(archive)
        native=b.read(archives[0]);assert native==b.read(archives[1])
        absent=tmp/'must-not-link';link=subprocess.run(['/usr/bin/cc','-Wl,--whole-archive',str(archives[0]),'-Wl,--no-whole-archive','-lcrypto','-pthread','-o',str(absent)],env=env,capture_output=True,timeout=60, stdin=subprocess.DEVNULL, close_fds=True)
        missing=set(re.findall(r"undefined reference to [`']([^'`]+)'",link.stderr.decode()))
        if not link.returncode or absent.exists() or missing!={'imortal_control_host_v2_enroll'}:raise ValueError('EXACT_MANDATORY_ADAPTER_LINK_DENIAL_REQUIRED:'+str(sorted(missing)))
        # I_Mortal build-input review stops at the mandatory production-adapter
        # link denial. Never manufacture an executable with accepting test ports.
        entries={n:(unpacked/n,row['sha256']) for n,row in manifest['files'].items()};b.add(entries,NATIVE,archives[0],b.sha(native));staged=tmp/'staged';rows=b.stage(entries,staged,manifest['empty_directories'])
        assert len(rows)==1154 and all(rows[n]==row for n,row in manifest['files'].items())
        for n,h in inputs.items():b.pinned(ROOT/n,h)
        output.mkdir(mode=0o700)
        command=['/usr/bin/mksquashfs',str(staged),str(output/'receiver-roots.squashfs'),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress']
        run(command,timeout=300);command[2]=str(tmp/'second.squashfs');run(command,timeout=300);result=b.read(output/'receiver-roots.squashfs');assert result==b.read(tmp/'second.squashfs')
        for i,snapshot in enumerate([output/'receiver-roots.squashfs',tmp/'second.squashfs']):
            dest=tmp/('readback-'+str(i));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(snapshot)]);b.tree(dest,rows,manifest['empty_directories']);validate_members(run(['/usr/bin/ar','t',str(dest/NATIVE)]).stdout.decode().splitlines());assert b.sha(b.read(dest/NATIVE))==b.sha(native)
        for n,h in inputs.items():b.pinned(ROOT/n,h)
        updated=dict(manifest);updated['files']=rows;updated['required_roles']=dict(manifest['required_roles'],native_control_v2_build_archive={'path':NATIVE,'sha256':b.sha(native)})
        for n,h in inputs.items():
            if n in manifest['input_sha256'] and manifest['input_sha256'][n]!=h:raise ValueError('OLD_INPUT_CHANGED')
        updated['input_sha256']=dict(manifest['input_sha256'],**inputs);(output/'manifest.json').write_text(json.dumps(updated,indent=2)+'\n')
        report=dict(scope='immutable-v2-core-build-inputs-not-service-activation',files_verified=1154,old_files_preserved=1153,new_files=1,native_modules=len(MODULES),two_independent_archive_compilations_match=True,two_images_match=True,two_full_readbacks_verified=True,mandatory_adapter_only_missing_link_symbol=True,test_adapter_linked=False,production_closure_accepted=False,fixture_or_operator_files_added=False,native_archive_sha256=b.sha(native),image_sha256=b.sha(result),manifest_sha256=b.sha(b.read(output/'manifest.json')),input_sha256=inputs,production_host_linked=False,archive_is_executable=False,legacy_measurement_and_supervision_archives_preserved_not_v2_accepted=True,whole_runtime_and_guardian_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,credential_enrollment_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n');return report
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();report=build(args.output);print(json.dumps({k:v for k,v in report.items() if k!='input_sha256'}))
