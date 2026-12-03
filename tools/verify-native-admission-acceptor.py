"""I_Mortal offline native acceptor candidate; no listener/service deployment."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'components/provider-admission-authority'
GUARD=ROOT/'components/tee-secret-runtime'

def main():
    assert os.name=='posix' and os.getuid()!=0 and os.getgid()!=0
    output=ROOT/'artifacts/I_Mortal-native-capsule-reader-20261104'
    assert not output.exists()
    tool=ROOT/'tools/release-hardening/native_key_custody.py'
    paths=[Path(__file__),tool,BASE/'admission_acceptor_v1.c',BASE/'admission_acceptor_v1.h',
           BASE/'tests/test_admission_acceptor_v1.c',BASE/'tests/test_admission_mapping_v1.c',GUARD/'runtime_guard.c',GUARD/'runtime_guard.h']
    snapshot=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    before=snapshot()
    spec=importlib.util.spec_from_file_location('imortal_acceptor_custody',tool)
    custody=importlib.util.module_from_spec(spec);spec.loader.exec_module(custody)
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    def run(args):
        p=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=30)
        assert p.returncode==0,(p.returncode,p.stderr[-1500:])
        return p.stdout
    flags=['-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fanalyzer',
           '-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3',
           '-ffile-prefix-map='+str(ROOT)+'=/src','-I'+str(BASE),'-I'+str(GUARD)]
    archives=[];results=[]
    with tempfile.TemporaryDirectory(prefix='imortal-native-acceptor-review-') as directory:
        temp=Path(directory)
        for repeat in range(2):
            build=temp/str(repeat);build.mkdir();objects=[]
            for source in (BASE/'admission_acceptor_v1.c',GUARD/'runtime_guard.c'):
                obj=build/(source.stem+'.o');run(['/usr/bin/cc',*flags,'-c',str(source),'-o',str(obj)]);objects.append(str(obj))
            archive=build/'imortal-admission-acceptor-v1.a'
            run(['/usr/bin/ar','rcsD',str(archive),*objects])
            assert run(['/usr/bin/ar','t',str(archive)]).splitlines()==['admission_acceptor_v1.o','runtime_guard.o']
            raw=archive.read_bytes();archives.append(raw)
            inspection=custody.inspect_bytes(raw)
            assert inspection['no_known_forbidden_symbols'] and not inspection['violations']
            symbols=run(['/usr/bin/nm','-u',str(archive)])
            forbidden={'bind','listen','connect','socket','system','execve','execveat','posix_spawn','fork','getenv','dlopen'}
            assert not forbidden&{line.split()[-1] for line in symbols.splitlines() if line.split()}
            # Test the re-read immutable archive, not newly linked production C.
            extracted=build/'readback.a';extracted.write_bytes(raw)
            assert hashlib.sha256(extracted.read_bytes()).digest()==hashlib.sha256(raw).digest()
            for name,count in [('acceptor',42),('mapping',40)]:
                fixture=build/('fixture-'+name)
                run(['/usr/bin/cc',*flags,str(BASE/('tests/test_admission_'+name+'_v1.c')),str(extracted),'-o',str(fixture)])
                for case in range(count):
                    result=run([str(fixture),str(case)])
                    assert json.loads(result)=={'passed':True}
                    results.append({'run':repeat+1,'suite':name,'case':case,'passed':True})
        assert archives[0]==archives[1] and snapshot()==before
        output.mkdir(mode=0o700)
        (output/'imortal-admission-acceptor-v1.a').write_bytes(archives[0])
        report=dict(title='I_Mortal native sealed public capsule reader software review',
            source_sha256=before,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),
            two_archives_identical=True,two_archive_readbacks_verified=True,
            tests_per_run=82,acceptor_cases_per_run=42,mapping_and_reader_cases_per_run=40,runs=2,tests_skipped=0,all_cases_passed=True,
            static_analysis_and_warnings_passed=True,ipv4_and_ipv6_exercised=True,
            actual_kernel_accept4_denial_exercised=True,existing_guard_still_denies_acceptor=True,
            extra_descriptors_and_listener_aliases_denied=True,owned_connection_closed_after_denial=True,
            borrowed_listener_preserved=True,pre_and_post_accept_deadlines_checked=True,
            mandatory_currentness_port=True,no_bind_listen_connect_or_socket_creation=True,
            key_loading_or_export_api_added=False,native_custody_inspection=inspection,
            fixtures_packaged=False,operator_fixture_keys_generated=False,
            native_accept_once_implemented=True,native_accept_loop_installed=False,
            native_sealed_public_capsule_mapping_implemented=True,
            fixed_fd4_native_capsule_reader_implemented=True,
            independent_expected_file_identity_and_exact_bytes_required=True,
            reader_does_not_consume_or_change_borrowed_descriptors=True,
            irreversible_transition_failure_terminates_process=True,
            native_to_python_capsule_loader_installed=False,
            shared_kernel_clock_domain_accepted=False,
            raw_socket_tls_handoff_installed=False,production_tls_identity_enrolled=False,
            independently_operated_authority_accepted=False,full_identifier_obfuscation=False,
            all_five_platforms_accepted=False,browser_accepted=False,
            cloud_resources_modified=False,production_keys_accessed=False,
            production_ready=False,live_signing_enabled=False)
        (output/'cases.json').write_text(json.dumps(results,indent=2)+'\n')
        (output/'review.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({k:v for k,v in report.items() if k not in ('source_sha256','native_custody_inspection')}))

if __name__=='__main__':main()
