"""Trusted offline sealed-exec collector fixtures; no authority or activation."""
import ctypes,fcntl,hashlib,json,os,subprocess,tempfile
from pathlib import Path
F_ADD_SEALS=1033;F_SEAL_SEAL=1;F_SEAL_SHRINK=2;F_SEAL_GROW=4;F_SEAL_WRITE=8
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/tee-secret-runtime/control_executable_measurement.c','components/tee-secret-runtime/control_executable_measurement.h','components/tee-secret-runtime/tests/test_control_executable_measurement.c','tools/verify-control-executable-measurement.py']
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    def run(args,**kw):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=45,**kw)
        assert p.returncode==0 and not p.stderr,p.stderr
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    out=ROOT/'artifacts/control-executable-measurement-20261102';out.mkdir(exist_ok=True);runs=0
    with tempfile.TemporaryDirectory(prefix='imortal-measured-exe-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',str(BASE/'control_executable_measurement.c'),str(BASE/'runtime_guard.c'),str(BASE/'tests/test_control_executable_measurement.c'),'-lcrypto','-pthread',*[f'-Wl,--wrap={n}' for n in ['pread','EVP_DigestFinal_ex','fstatfs','openat','EVP_DigestUpdate']],'-o',str(exe)])
        data=exe.read_bytes();expected=hashlib.sha256(data).hexdigest()
        for _ in range(2):
            assert run([str(exe),'0'])=='DENY';runs+=1
            for seals in [0,F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL,F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL]:
                libc=ctypes.CDLL(None,use_errno=True);libc.memfd_create.argtypes=[ctypes.c_char_p,ctypes.c_uint];libc.memfd_create.restype=ctypes.c_int
                fd=libc.memfd_create(b'public-native-test',2);assert fd>=0
                try:
                    assert os.write(fd,data)==len(data)
                    if seals:fcntl.fcntl(fd,F_ADD_SEALS,seals)
                    for mode in [0,1,2,3,4,5,7,8,9]:
                        result=run([f'/proc/self/fd/{fd}',str(mode)],pass_fds=(fd,))
                        assert result==(expected if mode==0 and seals&F_SEAL_WRITE else 'DENY'),(mode,result)
                        runs+=1
                finally:os.close(fd)
        archives=[]
        for i in range(2):
            obj=tmp/'control_executable_measurement.o';archive=tmp/(str(i)+'.a')
            run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_executable_measurement.c'),'-o',str(obj)])
            run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1];(out/'control-executable-measurement.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='running-sealed-executable-byte-identity-not-approval',source_sha256=pins,native_runs=runs,actual_sealed_memfd_exec_tested=True,unsealed_disk_and_partially_sealed_exec_denied=True,wrong_thread_read_hash_proc_type_and_open_faults_denied=True,descriptor_inventory_preserved=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),production_adapter_supplied=False,independent_admission_accepted=False,dependency_image_measured=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,archive_installed=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
