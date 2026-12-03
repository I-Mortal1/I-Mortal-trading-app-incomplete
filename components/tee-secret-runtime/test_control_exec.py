"""Actual packaged Node behind root policy and sealed FD loader; no authority."""
import importlib.util,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    assert os.geteuid()!=0
    spec=importlib.util.spec_from_file_location('isolated_exec_snapshot',ROOT/'tools/release-hardening/assemble_receiver_roots.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
    sources=['receiver_root_policy.c','control_exec.c','runtime_guard.c']
    names=sources+[s[:-2]+'.h' for s in sources if s!='receiver_isolated_exec.c']+['tests/test_control_exec.c','tests/control_exec_target.c','test_control_exec.py']
    pins={n:b.sha(b.read(BASE/n)) for n in names};env={'PATH':'/usr/bin:/bin','LC_ALL':'C','IMORTAL_UNTRUSTED_ENVIRONMENT':'public-canary'}
    candidate=ROOT/'artifacts/guardian-candidate-20261102/candidate';review=json.loads(b.read(candidate/'build-review.json'));manifest=json.loads(b.pinned(candidate/'manifest.json',review['manifest_sha256']));b.pinned(candidate/'receiver-roots.squashfs',review['image_sha256'])
    def run(args,timeout=60):
        r=subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=timeout)
        if r.returncode:raise RuntimeError('ISOLATED_RECEIVER_BUILD_FAILED:'+r.stderr[:1600])
        return r
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-fPIC','-fvisibility=hidden','-ffile-prefix-map='+str(BASE)+'=/src']
    with tempfile.TemporaryDirectory(prefix='imortal-isolated-receiver-') as tmp:
        work=Path(tmp);root=work/'root';runner=work/'runner'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(root),str(candidate/'receiver-roots.squashfs')],120);b.tree(root,manifest['files'],manifest['empty_directories']);node=root/'roots/python'
        for source in sources:run(['cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(source+'.analysis.o'))])
        target=work/'target';run(['cc',*flags,'-static','tests/control_exec_target.c','-o',str(target)])
        run(['cc',*flags,*sources,'tests/test_control_exec.c','-lcrypto','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(runner)])
        for case in range(33):
            args=['/usr/bin/bwrap','--unshare-all','--unshare-user','--die-with-parent','--new-session','--clearenv','--setenv','IMORTAL_UNTRUSTED_ENVIRONMENT','public-canary','--cap-drop','ALL','--disable-userns','--assert-userns-disabled','--tmpfs','/']
            for directory in ['lib','lib64','etc','opt']:args+=['--bind' if case==27 and directory=='opt' else '--ro-bind',str(node/directory),'/'+directory]
            args+=['--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state','--dir','/tmp/empty-certs','--dir','/tmp/no-provider-modules','--ro-bind',str(runner),'/dev/isolated-receiver-test','--ro-bind',str(target),'/dev/control-target']
            if case==26:args+=['--dir','/unexpected']
            args+=['--chdir','/','--remount-ro','/','--','/dev/isolated-receiver-test',str(case)]
            result=subprocess.run(args,cwd=BASE,env=env,capture_output=True,timeout=30)
            expected=0 if case in (0,32) else 77
            if result.returncode!=expected or result.stdout or result.stderr:raise RuntimeError(f'ISOLATED_RECEIVER_CASE_FAILED:{case}:{result.returncode}:'+result.stderr.decode(errors='replace')[:1200])
        archives=[]
        for iteration in range(2):
            objects=[]
            for source in sources:
                obj=work/(source+'.o');run(['cc',*flags,'-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
            archive=work/(str(iteration)+'.a');run(['ar','rcsD',str(archive),*objects]);archives.append(b.read(archive))
        assert archives[0]==archives[1]
    assert pins=={n:b.sha(b.read(BASE/n)) for n in names}
    out=ROOT/'artifacts/control-sealed-exec-20261102';out.mkdir(exist_ok=True)
    (out/'control-exec.review-only.a').write_bytes(archives[0])
    report=dict(scope='native-control-sealed-ELF-public-config-fixed-descriptors-software-only',source_sha256=pins,candidate_image_sha256=review['image_sha256'],candidate_manifest_sha256=review['manifest_sha256'],actual_isolated_cases=33,actual_sealed_control_fixture_exec=True,production_native_control_host_executed=False,environment_canary_removed=True,positive_channel_profiles=2,total_denial_cases=31,archive_reproducible=True,archive_sha256=b.sha(archives[0]),archive_installed=False,independent_root_policy_enrolled=False,real_authority_peers_authenticated=False,production_bootstrap_accepted=False,principal_control_hosts_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
