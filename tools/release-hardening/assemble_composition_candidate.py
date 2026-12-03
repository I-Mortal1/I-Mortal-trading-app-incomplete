"""Offline immutable build-input increment; no deployment, entrypoint or authority."""
import argparse,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('composition_roots_base',Path(__file__).with_name('assemble_receiver_roots.py'))
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
ROOT=b.ROOT
NATIVE='build-inputs/native/receiver-control-composition.a'
PRINCIPAL='roots/python/opt/imortal-components/application/imortal_principal_bootstrap.cpython-312-x86_64-linux-gnu.so'
MODULES=['projection_wait.c', 'projection_startup.c', 'receiver_projection_bootstrap.c', 'receiver_principal_factory.c', 'receiver_principal.c', 'receiver_node_relay.c', 'receiver_control_client.c', 'receiver_control_client_codec.c', 'receiver_control.c', 'receiver_control_codec.c', 'receiver_export.c', 'receiver_challenge.c', 'receiver_stream.c', 'provider_supervisor.c', 'provider_spawn.c', 'provider_watchdog.c', 'receiver_lease.c', 'receiver_result_ipc.c', 'receiver_result.c', 'receiver_bundle.c', 'receiver_operation.c', 'receiver_message.c', 'receiver_peers.c', 'receiver_peer_idle.c', 'provider_admission.c', 'registry_receipt.c', 'runtime_guard.c', 'control_startup.c', 'control_bootstrap_input.c', 'control_bootstrap.c', 'receiver_role_group.c', 'provider_group.c']

def validate_members(values):
    expected=[n+'.o' for n in MODULES]
    if type(values) is not list or len(values)!=len(expected) or set(values)!=set(expected):raise ValueError('EXACT_REVIEWED_PRODUCTION_MEMBERS_REQUIRED')

def validate_base(plan,manifest):
    if any(plan.get(k) is not False for k in ['enabled','production_ready','live_signing_enabled','credential_enrollment_enabled']):raise ValueError('DISABLED_BASE_REQUIRED')
    if (manifest.get('protocol')!='imortal-receiver-multi-root-candidate-v1' or len(manifest.get('files',{}))!=1149
        or manifest.get('production_entrypoint') is not None or manifest.get('release_approved') is not False
        or manifest.get('production_ready') is not False or manifest.get('live_signing_enabled') is not False
        or set(manifest.get('required_roles',{}))!=set(b.ROLES)|{'native_guardian_archive'}
        or NATIVE in manifest['files'] or PRINCIPAL in manifest['files']):raise ValueError('EXACT_UNAPPROVED_BASE_REQUIRED')

def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_REQUIRED')
    output=Path(output)
    if not output.is_absolute() or output.resolve()!=output or not output.is_relative_to(ROOT/'artifacts') or output.exists() or not output.parent.is_dir():raise ValueError('FRESH_ARTIFACT_REQUIRED')
    inputs={};env={'PATH':'/usr/bin:/bin','LC_ALL':'C'};base=ROOT/'components/tee-secret-runtime'
    def pin(n,h=None):
        raw=b.read(ROOT/n);actual=b.sha(raw)
        if h is not None and h!=actual:raise ValueError('INPUT_PIN_MISMATCH')
        if n in inputs and inputs[n]!=actual:raise ValueError('INPUT_CHANGED')
        inputs[n]=actual;return raw
    def doc(n,h=None):return json.loads(pin(n,h))
    def run(args,timeout=180,cwd=None):return subprocess.run(args,cwd=cwd,env=env,capture_output=True,check=True,timeout=timeout, stdin=subprocess.DEVNULL, close_fds=True)
    for script in ['assemble_receiver_roots.py','assemble_composition_candidate.py']:pin('tools/release-hardening/'+script)
    plan=doc('deployment/production-completion/guardian-image-candidate.pending.json');manifest=doc(plan['manifest'],plan['manifest_sha256']);validate_base(plan,manifest);image=pin(plan['candidate'],plan['image_sha256'])
    native=doc('artifacts/supervised-node-runtime-20261102/review.json');held=doc('artifacts/principal-bootstrap-held-channel-20261102/review.json')
    if (native.get('total_scenario_cases')!=16 or native.get('actual_node_runtime') is not True or native.get('actual_guarded_native_relay') is not True
        or native.get('node_child_reaped') is not True or native.get('original_proof_missing_or_invalid_never_adopted') is not True
        or held.get('total_cases')!=50 or held.get('connected_channel_during_hold_tested') is not True):raise ValueError('REVIEWED_COMPOSITION_REQUIRED')
    for report,prefix in [(native,'components/tee-secret-runtime/'),(held,'')]:
        if report.get('production_ready') is not False or report.get('live_signing_enabled') is not False:raise ValueError('NO_ACTIVATION_FROM_EVIDENCE')
        for n,h in report['source_sha256'].items():pin(prefix+n,h)
    if len(held['compiled_artifact'])!=1:raise ValueError('EXACT_PRINCIPAL_ARTIFACT_REQUIRED')
    artifact,h=next(iter(held['compiled_artifact'].items()));b.name(artifact)
    principal=pin('artifacts/principal-bootstrap-held-channel-20261102/'+artifact,h)
    if not principal.startswith(b'\x7fELF'):raise ValueError('ELF_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='imortal-composition-candidate-') as tmp:
        temp=Path(tmp);old=temp/'base.squashfs';old.write_bytes(image);unpacked=temp/'base';run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(unpacked),str(old)])
        b.tree(unpacked,manifest['files'],manifest['empty_directories'])
        flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(base)+'=/src']
        objects=[]
        for n in MODULES:
            pin('components/tee-secret-runtime/'+n,native['source_sha256'][n])
            dependencies=run(['/usr/bin/cc','-I.','-MM',n],cwd=base).stdout.decode().replace(chr(92)+chr(10),' ').split(':',1)[1].split()
            for dep in dependencies:
                if Path(dep).name!=dep or Path(dep).suffix not in ('.c','.h'):raise ValueError('LOCAL_CLOSURE_REQUIRED')
                pin('components/tee-secret-runtime/'+dep)
            obj=temp/(n+'.o');run(['/usr/bin/cc',*flags,'-c',n,'-o',str(obj)],cwd=base);run(['/usr/bin/strip','--strip-debug',str(obj)]);objects.append(str(obj))
        archives=[]
        for i in range(2):
            archive=temp/(str(i)+'.a');run(['/usr/bin/ar','rcsD',str(archive),*objects]);archives.append(archive)
        archive_bytes=b.read(archives[0]);assert archive_bytes==b.read(archives[1]);validate_members(run(['/usr/bin/ar','t',str(archives[0])]).stdout.decode().splitlines())
        entries={n:(unpacked/n,row['sha256']) for n,row in manifest['files'].items()};module=temp/'principal.so';module.write_bytes(principal)
        b.add(entries,NATIVE,archives[0],b.sha(archive_bytes));b.add(entries,PRINCIPAL,module,h)
        staged=temp/'staged';rows=b.stage(entries,staged,manifest['empty_directories']);assert len(rows)==1151 and all(rows[n]==v for n,v in manifest['files'].items());output.mkdir(mode=0o700)
        command=['/usr/bin/mksquashfs',str(staged),str(output/'receiver-roots.squashfs'),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress']
        run(command,300);command[2]=str(temp/'second.squashfs');run(command,300);result=b.read(output/'receiver-roots.squashfs');assert result==b.read(temp/'second.squashfs')
        for i,snapshot in enumerate([output/'receiver-roots.squashfs',temp/'second.squashfs']):
            dest=temp/('readback-'+str(i));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(dest),str(snapshot)]);b.tree(dest,rows,manifest['empty_directories']);validate_members(run(['/usr/bin/ar','t',str(dest/NATIVE)]).stdout.decode().splitlines())
        for n,h in inputs.items():b.pinned(ROOT/n,h)
        updated=dict(manifest);updated['files']=rows;updated['required_roles']=dict(manifest['required_roles'],native_control_composition_archive={'path':NATIVE,'sha256':b.sha(archive_bytes)},compiled_principal_hold={'path':PRINCIPAL,'sha256':b.sha(principal)})
        for n,h in inputs.items():
            if n in manifest['input_sha256'] and manifest['input_sha256'][n]!=h:raise ValueError('PREVIOUS_INPUT_CHANGED')
        updated['input_sha256']=dict(manifest['input_sha256'],**inputs);(output/'manifest.json').write_text(json.dumps(updated,indent=2)+'\n')
        report=dict(scope='fresh-composition-build-inputs-not-production-host',files_verified=1151,old_files_preserved=1149,new_files=2,required_roles=9,native_members=len(MODULES),native_archive_sha256=b.sha(archive_bytes),compiled_principal_sha256=b.sha(principal),two_archives_identical=True,two_images_identical=True,two_readbacks_verified=True,image_sha256=b.sha(result),manifest_sha256=b.sha(b.read(output/'manifest.json')),input_sha256=inputs,operator_or_fixture_files_added_to_image=False,production_launcher_linked=False,native_archive_is_executable=False,complete_three_runtime_immutable_launch_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False,credential_enrollment_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n');return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();print(json.dumps(build(args.output)))
