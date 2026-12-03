"""Fresh unsigned receiver build-input candidate. Never deploys or enables it."""
import argparse,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('receiver_roots_base',Path(__file__).with_name('assemble_receiver_roots.py'))
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
ROOT=b.ROOT;DEST='build-inputs/native/receiver-guardian.a'
MODULES=['receiver_guardian_adapter','receiver_role_group','provider_group','provider_spawn','receiver_cgroup_binding','receiver_cgroup_observer']
def validate_members(values):
    if type(values) is not list or len(values)!=6 or set(values)!={n+'.c.o' for n in MODULES}:raise ValueError('EXACT_PRODUCTION_ARCHIVE_MEMBERS_REQUIRED')
def validate_base(plan,manifest):
    if any(plan.get(k) is not False for k in ['enabled','production_ready','live_signing_enabled','credential_enrollment_enabled']):raise ValueError('DISABLED_BASE_REQUIRED')
    if manifest.get('protocol')!='imortal-receiver-multi-root-candidate-v1' or manifest.get('production_ready') is not False or manifest.get('live_signing_enabled') is not False or manifest.get('production_entrypoint') is not None:raise ValueError('UNAPPROVED_BASE_REQUIRED')
    if len(manifest.get('files',{}))!=1148 or set(manifest.get('required_roles',{}))!=set(b.ROLES) or DEST in manifest['files']:raise ValueError('EXACT_BASE_CLOSURE_REQUIRED')
def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_REQUIRED')
    output=Path(output)
    if not output.is_absolute() or output.resolve()!=output or not output.is_relative_to(ROOT/'artifacts') or output.exists() or not output.parent.is_dir():raise ValueError('FRESH_ARTIFACT_REQUIRED')
    inputs={};env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    def pin(n,h=None):
        raw=b.read(ROOT/n);actual=b.sha(raw)
        if h is not None and actual!=h:raise ValueError('INPUT_PIN_MISMATCH')
        inputs[n]=actual;return raw
    def document(n,h=None):return json.loads(pin(n,h))
    def run(args,timeout=180):return subprocess.run(args,capture_output=True,check=True,timeout=timeout,env=env, stdin=subprocess.DEVNULL, close_fds=True)
    for script in ['assemble_receiver_roots.py','assemble_guardian_candidate.py']:pin('tools/release-hardening/'+script)
    plan=document('deployment/production-completion/receiver-roots-assembly.pending.json')
    manifest=document(plan['manifest'],plan['manifest_sha256']);validate_base(plan,manifest)
    image=pin(plan['candidate'],plan['image_sha256'])
    native=document('artifacts/receiver-guardian-adapter-20261102/review.json')
    kernel=document('artifacts/guardian-kernel-20261102/review.json')
    if native.get('archive_reproducible') is not True or kernel.get('kernel_scenarios_passed')!=3 or kernel.get('local_test_groups_removed') is not True:raise ValueError('REVIEWED_NATIVE_KERNEL_INPUT_REQUIRED')
    for report in [native,kernel]:
        if report.get('production_ready') is not False or report.get('live_signing_enabled') is not False:raise ValueError('NO_ACTIVATION_FROM_EVIDENCE')
        for name,h in report['source_sha256'].items():pin('components/tee-secret-runtime/'+name,h)
    archive=pin('artifacts/receiver-guardian-adapter-20261102/receiver-guardian-adapter.review-only.a',native['archive_sha256'])
    with tempfile.TemporaryDirectory(prefix='imortal-guardian-candidate-') as tmp:
        temp=Path(tmp);snapshot=temp/'base.squashfs';snapshot.write_bytes(image);base=temp/'base'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(base),str(snapshot)])
        b.tree(base,manifest['files'],manifest['empty_directories'])
        entries={n:(base/n,row['sha256']) for n,row in manifest['files'].items()}
        addition=temp/'guardian.a';addition.write_bytes(archive)
        validate_members(run(['/usr/bin/ar','t',str(addition)]).stdout.decode('ascii').splitlines())
        b.add(entries,DEST,addition,native['archive_sha256'])
        staged=temp/'staged';rows=b.stage(entries,staged,manifest['empty_directories']);output.mkdir(mode=0o700)
        command=['/usr/bin/mksquashfs',str(staged),str(output/'receiver-roots.squashfs'),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress']
        run(command,300);command[2]=str(temp/'second.squashfs');run(command,300)
        result_image=b.read(output/'receiver-roots.squashfs');assert result_image==b.read(temp/'second.squashfs')
        extracted=None
        for i,snapshot in enumerate([output/'receiver-roots.squashfs',temp/'second.squashfs']):
            extracted=temp/('readback-'+str(i));run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(snapshot)]);b.tree(extracted,rows,manifest['empty_directories'])
        # Exercise the exact packaged archive. Test sources/ELF remain OUTSIDE image.
        executable=output/'packaged-archive-kernel-test.review-only'
        flags=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-I'+str(ROOT/'components/tee-secret-runtime')]
        run(['/usr/bin/cc',*flags,str(ROOT/'components/tee-secret-runtime/tests/test_guardian_kernel.c'),str(extracted/DEST),'-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(executable)])
        for name,h in inputs.items():b.pinned(ROOT/name,h)
        updated=dict(manifest);updated['files']=rows;updated['required_roles']=dict(manifest['required_roles'],native_guardian_archive={'path':DEST,'sha256':native['archive_sha256']});updated['input_sha256']=dict(manifest['input_sha256'],**inputs)
        (output/'manifest.json').write_text(json.dumps(updated,indent=2)+'\n')
        report=dict(scope='fresh-receiver-with-guardian-build-input-not-executable-service',files_verified=len(rows),old_files_preserved=len(manifest['files']),new_files=1,required_roles=7,two_builds_identical=True,two_readbacks_verified=True,archive_members_verified=MODULES,image_sha256=b.sha(result_image),manifest_sha256=b.sha(b.read(output/'manifest.json')),test_elf_sha256=b.sha(b.read(executable)),input_sha256=inputs,operator_or_fixture_files_added_to_image=False,production_launcher_linked=False,native_archive_is_executable=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(report,indent=2)+'\n');return report
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();print(json.dumps(build(args.output)))
