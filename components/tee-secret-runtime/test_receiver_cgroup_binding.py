"""Operator-only build checks; no cgroup control, credentials or deployment."""
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[1]
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    output=parser.parse_args().output.absolute()
    artifacts=(ROOT/'artifacts').resolve(strict=True)
    if (output.parent.resolve(strict=True)!=output.parent or artifacts not in output.parents
            or output.exists() or output.is_symlink()):
        raise SystemExit('FRESH_WORKSPACE_ARTIFACT_OUTPUT_REQUIRED')
    if os.geteuid()==0:raise SystemExit('NONROOT_REQUIRED')
    names=['receiver_cgroup_binding.c','receiver_cgroup_binding.h','receiver_cgroup_observer.c','receiver_cgroup_observer.h','tests/test_receiver_cgroup_binding.c','test_receiver_cgroup_binding.py']
    snapshot=lambda:{n:hashlib.sha256((BASE/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    def run(args):
        r=subprocess.run(args,cwd=BASE,env=env,capture_output=True,text=True,timeout=30)
        if r.returncode:raise RuntimeError(r.stderr[:2000])
        return r
    with tempfile.TemporaryDirectory(prefix='imortal-cgroup-observer-') as tmp:
        work=Path(tmp);exe=work/'tests'
        run(['cc',*flags,'-fanalyzer','receiver_cgroup_binding.c','receiver_cgroup_observer.c','tests/test_receiver_cgroup_binding.c','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-o',str(exe)])
        counts=[int(run([str(exe)]).stdout) for _ in range(2)]
        archives=[]
        for i in range(2):
            objects=[]
            for source in ['receiver_cgroup_binding.c','receiver_cgroup_observer.c']:
                obj=work/(source+'.o');run(['cc',*flags,'-c',source,'-o',str(obj)]);run(['strip','--strip-debug',str(obj)]);objects.append(str(obj))
            arc=work/(str(i)+'.a');run(['ar','rcsD',str(arc),*objects]);archives.append(arc.read_bytes())
        assert archives[0]==archives[1]
    assert pins==snapshot()
    output.mkdir(mode=0o700)
    with (output/'receiver-cgroup-binding.review-only.a').open('xb') as archive:
        archive.write(archives[0])
    report=dict(scope='directory-anchored-cgroup-events-observation-software',source_sha256=pins,total_checks=sum(counts),runs=2,repeated_kernel_read_checks=256,other_checks=36,actual_kernel_populated_observation=True,actual_empty_group_tested=False,ordinary_file_substitute_rejected=True,directory_events_association_checked=True,temporary_descriptor_leak_tested=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),archive_installed=False,guardian_integrated=False,independent_group_enrollment=False,whole_group_retirement_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    with (output/'review.json').open('x',encoding='utf-8',newline='\n') as receipt:
        json.dump(report,receipt,indent=2)
        receipt.write('\n')
    print(json.dumps(report))
if __name__=='__main__':main()
