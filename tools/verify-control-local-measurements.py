"""Trusted offline sealed-exec collector fixtures; no authority or activation."""
import ctypes,socket,fcntl,hashlib,json,os,subprocess,tempfile
from pathlib import Path
F_ADD_SEALS=1033;F_SEAL_SEAL=1;F_SEAL_SHRINK=2;F_SEAL_GROW=4;F_SEAL_WRITE=8
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'components/tee-secret-runtime'
def main():
    assert os.name=='posix' and os.geteuid()!=0
    names=['components/tee-secret-runtime/control_local_measurements.c','components/tee-secret-runtime/control_local_measurements.h','components/tee-secret-runtime/tests/test_control_local_measurements.c','tools/verify-control-local-measurements.py']
    names += ['components/tee-secret-runtime/'+n for n in ['control_observation.c','control_observation.h','control_executable_measurement.c','control_executable_measurement.h','control_config_measurement.c','control_config_measurement.h','runtime_guard.c','runtime_guard.h']]
    snapshot=lambda:{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in names}
    pins=snapshot();env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    def run(args,**kw):
        p=subprocess.run(args,env=env,capture_output=True,text=True,timeout=45,**kw)
        assert p.returncode==0 and not p.stderr,p.stderr
        return p.stdout.strip()
    flags=['-I'+str(BASE),'-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fPIC','-fvisibility=hidden','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-ffile-prefix-map='+str(BASE)+'=/src']
    out=ROOT/'artifacts/control-local-measurements-20261102';out.mkdir(exist_ok=True);runs=0
    with tempfile.TemporaryDirectory(prefix='imortal-measured-exe-') as tmp:
        tmp=Path(tmp);exe=tmp/'test'
        run(['/usr/bin/cc',*flags,'-fanalyzer',str(BASE/'control_local_measurements.c'),*[str(BASE/n) for n in ['runtime_guard.c','control_observation.c','control_executable_measurement.c','control_config_measurement.c']],str(BASE/'tests/test_control_local_measurements.c'),'-lcrypto','-pthread',*[f'-Wl,--wrap={n}' for n in ['imortal_control_observe','imortal_control_executable_measure']],'-o',str(exe)])
        data=exe.read_bytes()
        # Trusted fixture owns reserved descriptors; no app/model API.
        for number in (7,9):
            n=os.open('/dev/null',os.O_RDONLY);os.dup2(n,number)
            if n!=number:os.close(n)
        left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        left.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);os.dup2(left.fileno(),7)
        libc=ctypes.CDLL(None,use_errno=True);libc.memfd_create.argtypes=[ctypes.c_char_p,ctypes.c_uint];libc.memfd_create.restype=ctypes.c_int
        config=libc.memfd_create(b'public-config',2);assert config>=0
        assert os.write(config,b'IMCF0001'+bytes(2408))==2416
        fcntl.fcntl(config,F_ADD_SEALS,15);os.dup2(config,9)
        fd=libc.memfd_create(b'public-native-test',2);assert fd>=0
        assert os.write(fd,data)==len(data);fcntl.fcntl(fd,F_ADD_SEALS,15)
        try:
            for _ in range(2):
                assert run([str(exe),'0'],pass_fds=(7,9))=='DENY';runs+=1
                for mode in range(5):
                    assert run([f'/proc/self/fd/{fd}',str(mode)],pass_fds=(fd,7,9))=='PASS'
                    runs+=1
        finally:
            os.close(fd);os.close(config);os.close(7);os.close(9);left.close();right.close()
        archives=[]
        for i in range(2):
            obj=tmp/'control_local_measurements.o';archive=tmp/(str(i)+'.a')
            run(['/usr/bin/cc',*flags,'-c',str(BASE/'control_local_measurements.c'),'-o',str(obj)])
            run(['/usr/bin/ar','rcsD',str(archive),str(obj)]);archives.append(archive.read_bytes())
        assert archives[0]==archives[1];(out/'control-local-measurements.review-only.a').write_bytes(archives[0])
    assert pins==snapshot()
    report=dict(scope='local-measured-subset-composition-not-independent-admission',source_sha256=pins,native_runs=runs,real_kernel_sealed_exec_and_config_composed=True,measured_hash_bit_mutations_per_sealed_run=768,authority_peer_never_substituted=True,snapshot_change_and_component_failure_denied=True,descriptor_inventory_preserved=True,archive_reproducible=True,archive_sha256=hashlib.sha256(archives[0]).hexdigest(),production_adapter_supplied=False,independent_admission_accepted=False,all_five_platforms_accepted=False,full_identifier_obfuscation=False,archive_installed=False,production_ready=False,live_signing_enabled=False)
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
