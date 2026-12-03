"""Operator namespace diagnostic; local metadata discovery is only a fixture."""
import hashlib,importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    assert os.geteuid()!=0
    spec=importlib.util.spec_from_file_location('root_policy_snapshot',ROOT/'tools/release-hardening/assemble_receiver_roots.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
    names=['receiver_root_policy.c','receiver_root_policy.h','receiver_isolated_exec.c','tests/test_receiver_root_policy.c','test_receiver_root_policy.py']
    pins={n:b.sha(b.read(BASE/n)) for n in names};env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    candidate=ROOT/'artifacts/guardian-candidate-20261102/candidate';review=json.loads(b.read(candidate/'build-review.json'));manifest=json.loads(b.pinned(candidate/'manifest.json',review['manifest_sha256']));b.pinned(candidate/'receiver-roots.squashfs',review['image_sha256'])
    def run(args,timeout=60):
        result=subprocess.run(args,env=env,cwd=BASE,capture_output=True,text=True,timeout=timeout)
        if result.returncode:raise RuntimeError('ROOT_POLICY_TEST_FAILED:'+result.stderr[:1600])
        return result
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-root-policy-') as tmp:
        work=Path(tmp);root=work/'root';probe=work/'probe'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(root),str(candidate/'receiver-roots.squashfs')],120);b.tree(root,manifest['files'],manifest['empty_directories'])
        for source in ['receiver_root_policy.c','receiver_isolated_exec.c']:run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
        run(['cc',*flags,'-static','receiver_root_policy.c','tests/test_receiver_root_policy.c','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(probe)])
        run([str(probe),'-1','1']);checks=1
        for role,label in [(1,'node'),(2,'python')]:
            for scenario in range(12 if role==1 else 9):
                selected=root/'roots'/label
                args=['/usr/bin/bwrap','--unshare-all','--unshare-user','--die-with-parent','--new-session','--clearenv','--cap-drop','ALL','--disable-userns','--assert-userns-disabled','--tmpfs','/']
                for directory in (['usr','lib','lib64','etc','opt'] if role==1 else ['opt','lib','lib64','etc']):
                    args+=['--bind' if scenario==10 and directory=='opt' else '--ro-bind',str(selected/directory),'/'+directory]
                args+=['--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state']
                if scenario==9:args+=['--dir','/unexpected']
                args+=['--ro-bind',str(probe),'/dev/root-probe','--chdir','/tmp' if scenario==11 else '/','--remount-ro','/','--','/dev/root-probe',str(scenario),str(role)]
                result=subprocess.run(args,env=env,cwd=BASE,capture_output=True,text=True,timeout=20)
                if result.returncode:raise RuntimeError(f'ISOLATED_ROOT_CASE_FAILED:{role}:{scenario}:'+result.stderr[:1200])
                checks+=1
        archives=[]
        for iteration in range(2):
            objects=[]
            for source in ['receiver_root_policy.c','receiver_isolated_exec.c']:
                obj=work/(source+'.o');run(['cc',*flags,'-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
            archive=work/(str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(b.read(archive))
        assert archives[0]==archives[1]
    assert pins=={n:b.sha(b.read(BASE/n)) for n in names}
    out=ROOT/'artifacts/receiver-root-policy-20261102';out.mkdir(exist_ok=True)
    (out/'receiver-root-policy.review-only.a').write_bytes(archives[0])
    report=dict(scope='pre-exec-root-policy-kernel-namespace-software-only',source_sha256=pins,candidate_image_sha256=review['image_sha256'],candidate_manifest_sha256=review['manifest_sha256'],actual_root_checks=checks,positive_role_roots=2,host_root_denied=True,unexpected_root_entry_denied=True,writable_runtime_mount_denied=True,archive_reproducible=True,archive_sha256=b.sha(archives[0]),archive_installed=False,isolated_node_exec_linked_and_executed=False,principal_executable_host_implemented=False,native_control_executable_host_implemented=False,independent_root_policy_enrollment=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,cloud_resources_modified=False,credentials_accessed=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
