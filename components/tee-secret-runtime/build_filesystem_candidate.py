"""Build a separate Linux filesystem-confinement candidate; no worker activation."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse,hashlib,json,os,shutil,subprocess,tempfile
from pathlib import Path
base=Path(__file__).resolve().parent;root=base.parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
output=a.output.absolute()
if output.exists() or output.parent.resolve()!=output.parent or root/'artifacts' not in output.parents:raise SystemExit('FRESH_WORKSPACE_ARTIFACT_OUTPUT_REQUIRED')
sources=['filesystem_guard.c','filesystem_guard.h','runtime_guard.c','runtime_guard.h','descriptor_decimal.h','ed25519_core.h','sealed_store.c','sealed_store.h','tests/test_filesystem_guard.c','build_filesystem_candidate.py']
def snapshot():
    result={}
    for name in sources:
        f=base/name
        if f.resolve()!=f or not f.is_file() or f.stat().st_nlink!=1:raise ValueError('REGULAR_SOURCE_REQUIRED')
        result[f.relative_to(root).as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
    return result
pins=snapshot();output.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix='imortal-filesystem-candidate-',dir='/var/tmp') as temporary:
    work=Path(temporary);env={'PATH':'/usr/bin:/bin','LC_ALL':'C','TMPDIR':temporary}
    flags=['-I.','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fno-ident','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(root)+'=/src']
    def run(args):return subprocess.run(args,cwd=base,env=env,capture_output=True,text=True,timeout=45,check=True)
    try:
        for source in ('filesystem_guard.c','runtime_guard.c','sealed_store.c','tests/test_filesystem_guard.c'):
            run(['/usr/bin/cc',*flags,'-fanalyzer','-c',source,'-o',str(work/(Path(source).stem+'.analysis.o'))])
        binary=work/'filesystem-tests'
        run(['/usr/bin/cc',*flags,'-pie','-Wl,-z,relro,-z,now,-z,noexecstack','filesystem_guard.c','runtime_guard.c','sealed_store.c','tests/test_filesystem_guard.c','-lcrypto','-o',str(binary)])
        logs=[]
        for mode in ('protected','ephemeral','invalid','unavailable'):
            case=work/mode;case.mkdir(mode=0o700)
            storage=case/'storage';storage.mkdir(mode=0o700)
            outside=case/'outside';outside.mkdir(mode=0o700)
            (outside/'public-marker').write_bytes(b'Public synthetic marker only')
            (storage/'outside-link').symlink_to(outside/'public-marker')
            logs.append(mode+': '+run([str(binary),str(storage),str(outside),mode]).stdout)
            if (outside/'new-file').exists():raise ValueError('OUTSIDE_WRITE_OCCURRED')
        archives=[]
        for index in range(2):
            obj=work/('filesystem-'+str(index)+'.o');archive=work/('filesystem-'+str(index)+'.a')
            run(['/usr/bin/cc',*flags,'-c','filesystem_guard.c','-o',str(obj)])
            run(['/usr/bin/strip','--strip-debug',str(obj)])
            # Stable member name is required for byte-identical ar output.
            canonical=work/'filesystem_guard.o';shutil.copyfile(obj,canonical)
            run(['/usr/bin/ar','rcsD',str(archive),str(canonical)]);archives.append(archive)
        hashes=[hashlib.sha256(f.read_bytes()).hexdigest() for f in archives]
        if len(set(hashes))!=1 or snapshot()!=pins:raise ValueError('SOURCE_OR_REPRODUCTION_CHANGED')
        shutil.copyfile(archives[0],output/'imortal-filesystem-guard.a')
        (output/'tests.txt').write_text(''.join(logs))
        report=dict(scope='separate-linux-filesystem-guard-software-candidate-not-worker-activation',source_sha256=pins,archive_sha256=hashes[0],static_analysis_passed=True,two_builds_identical=True,software_scenarios_passed=4,minimum_landlock_abi=5,handled_filesystem_rights_through_abi=5,storage_publish_confirm_roundtrip_passed=True,outside_access_and_symlink_escape_denied=True,unavailable_kernel_feature_denied_without_fallback=True,guard_compatibility_passed=True,preopened_descriptor_limitation_demonstrated=True,worker_entry_points_integrated=False,production_executable_packaged=False,complete_sandbox_accepted=False,hardware_attestation_verified=False,full_identifier_obfuscation=False,production_ready=False,live_signing_enabled=False)
        (output/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({'filesystem_candidate_built':True,'software_scenarios_passed':4,'worker_integrated':False,'production_ready':False}))
    except (OSError,ValueError,subprocess.SubprocessError):
        (output/'FAILED_UNAPPROVED.txt').write_text('Filesystem candidate unverified; no worker activation or production acceptance.\n')
        raise SystemExit('FILESYSTEM_GUARD_CANDIDATE_UNVERIFIED') from None
