"""I_Mortal closed operator fixture; excluded from the runtime image."""
import json,os,resource,subprocess,sys,unittest
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
assert os.getuid()!=0 and os.getgid()!=0 and os.getuid()==os.geteuid() and os.getgid()==os.getegid()
with open('/proc/self/status') as stream:
    caps={line.split(':')[0]:line.split(':')[1].strip() for line in stream if line.startswith(('CapEff:','CapPrm:','CapInh:','CapAmb:'))}
assert len(caps)==4 and all(int(value,16)==0 for value in caps.values())
absent=('/home','/root','/mnt','/workspace','/bin','/usr','/.git','/.env')
assert all(not Path(name).exists() for name in absent)
runtime='/opt/imortal-python31216';application='/opt/imortal-components/application';libraries='/opt/imortal-components/libraries'
sys.path[:0]=[application,libraries]
import provider_authority as a,provider_challenges as c,provider_pairs as p,imortal_custody.journal as j
assert sys.version_info[:3]==(3,12,16) and all(m.__file__.startswith(application+'/') and m.__file__.endswith('.so') for m in (a,c,p,j))
assert not Path(application+'/imortal_host.cpython-312-x86_64-linux-gnu.so').exists()
assert all(not name.endswith('.py') for name in os.listdir(application))
tests='/fixtures/provider-tests';sys.path.append(tests)
suite=unittest.defaultTestLoader.discover(tests,pattern='test_provider_*.py')
result=unittest.TextTestRunner().run(suite)
assert result.wasSuccessful() and result.testsRun==293 and not result.skipped
cases=[]
for case in range(14):
    completed=subprocess.run(['/fixtures/bin/bridge',str(case),application,application,runtime,libraries],stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=30)
    assert completed.returncode==0,(case,completed.stderr[-1000:])
    assert json.loads(completed.stdout)=={'passed':True};cases.append({'suite':'bridge','case':case,'passed':True})
for case in range(3):
    completed=subprocess.run(['/fixtures/bin/full-tls',str(case),application,application,runtime,libraries,tests,'/tmp/tls-cache-'+str(case)],stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=30)
    assert completed.returncode==0,(case,completed.stderr[-1000:])
    assert json.loads(completed.stdout)=={'passed':True};cases.append({'suite':'full-tls' if case<2 else 'entropy-denial','case':case,'passed':True})
print(json.dumps(dict(compiled_tests=293,native_cases=cases,skips=0,nonroot=True,capabilities_zero=True,private_path_absence_checks=len(absent),all_imports_from_image=True,production_ready=False,live_signing_enabled=False)))
