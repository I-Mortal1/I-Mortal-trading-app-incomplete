"""I_Mortal operator-only packaged-runtime namespace tests; never a production launcher.

Mounts only the pinned candidate and minimal public test snapshots. No operator
home/project/credentials, host interpreter/libraries or public network is bound.
Kernel cgroup/whole-service retirement and real authority acceptance stay pending.
"""
import argparse,ast,importlib.util,json,os,re,subprocess,sys,tempfile
import stat
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m

def fixture_sources(root):
    """Closed AST import traversal of public fixtures, never product source."""
    reader=load('namespace_fixture_snapshot',Path(__file__).with_name('assemble_receiver_roots.py')).read
    root=Path(root);base=root/'components/tee-wallet-custody/tests'
    pending=[root/'components/model-principal-resolver/tests/test_model_principal.py'];seen={}
    while pending:
        p=pending.pop()
        if p in seen:continue
        if len(seen)>=32 or p.resolve()!=p or p.suffix!='.py' or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>1024*1024:raise ValueError('BOUNDED_PUBLIC_FIXTURE_REQUIRED')
        raw=reader(p,1024*1024);seen[p]=raw
        for node in ast.walk(ast.parse(raw)):
            modules=[a.name for a in node.names] if isinstance(node,ast.Import) else [node.module] if isinstance(node,ast.ImportFrom) else []
            for name in modules:
                if name and re.fullmatch('[a-z_][a-z0-9_]*',name) and (base/(name+'.py')).is_file():pending.append(base/(name+'.py'))
    if len({p.name for p in seen})!=len(seen):raise ValueError('FIXTURE_NAME_ALIAS_DENIED')
    return seen

def sandbox_policy():
    return load('I_Mortal_receiver_sandbox_dependency',ROOT/'components/analysis-worker-containment/namespace_policy.py')

def sandbox_source_pins():
    import hashlib
    policy=sandbox_policy()
    policy.reviewed_sandbox_digest()
    source='components/analysis-worker-containment/namespace_policy.py'
    binary='artifacts/I_Mortal-sandbox-native-build-execution-20261108/verified-native-output/bwrap.stripped.diagnostic.elf'
    return {source:hashlib.sha256((ROOT/source).read_bytes()).hexdigest(),binary:policy.REVIEWED_SANDBOX_SHA256}

def stage_sandbox(root,fixture):
    """Fixed public operator copy; no caller-selected binary or model port."""
    if not all(p.is_absolute() and p.resolve(strict=True)==p and p.is_dir() for p in (root,fixture)):
        raise ValueError('CANONICAL_PRIVATE_RECEIVER_LAYOUT_REQUIRED')
    base=root.parent.parent.parent
    allowed=(base.name.startswith('imortal-packaged-namespaces-') and fixture==base/(root.name+'-fixture')) or (base.name.startswith('imortal-packaged-composition-') and root.name=='python' and fixture==base/'probe')
    if root.name not in ('node','python') or root.parent.name!='roots' or root.parent.parent.name!='image' or not allowed:
        raise ValueError('PRIVATE_RECEIVER_LAYOUT_REQUIRED')
    metadata=base.stat()
    if os.name=='posix' and (metadata.st_uid!=os.geteuid() or stat.S_IMODE(metadata.st_mode)&0o077):
        raise ValueError('PRIVATE_RECEIVER_OWNER_REQUIRED')
    policy=sandbox_policy();content=policy._reviewed_bytes();path=fixture/'I_Mortal-bwrap'
    if not path.exists():
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0),0o600)
        try:
            remaining=memoryview(content)
            while remaining:
                count=os.write(fd,remaining)
                if count<=0:raise ValueError('PUBLIC_SANDBOX_COPY_FAILED')
                remaining=remaining[count:]
        finally:os.close(fd)
        path.chmod(0o500)
    policy.sandbox_candidate(fixture,policy.REVIEWED_SANDBOX_SHA256)
    return policy.REVIEWED_SANDBOX_SHA256

def command(role,root,fixture,sandbox_sha256=None):
    if role not in ('node','python') or not all(p.is_absolute() and p.resolve()==p for p in (root,fixture)):raise ValueError('EXPLICIT_CANONICAL_ROLE_ROOT_REQUIRED')
    binary=sandbox_policy().sandbox_candidate(fixture,sandbox_sha256)
    common=[binary,'--unshare-all','--unshare-user','--die-with-parent','--new-session','--clearenv','--cap-drop','ALL','--disable-userns','--assert-userns-disabled','--tmpfs','/']
    for name in (('usr','lib','lib64','etc','opt') if role=='node' else ('opt','lib','lib64','etc')):
        common+=['--ro-bind',str(root/name),'/'+name]
    common+=['--ro-bind',str(fixture),'/test','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--tmpfs','/state',
        '--dir','/tmp/empty-certs','--dir','/tmp/no-provider-modules','--setenv','PATH','/usr/bin','--setenv','LANG','C',
        '--setenv','SSL_CERT_FILE','/etc/imortal/ca-bundle.pem','--setenv','SSL_CERT_DIR','/tmp/empty-certs']
    if role=='python':common+=['--setenv','LD_LIBRARY_PATH','/opt/imortal-python31216/lib','--setenv','OPENSSL_CONF','/etc/imortal-openssl.cnf','--setenv','OPENSSL_MODULES','/tmp/no-provider-modules']
    else:common+=['--setenv','OPENSSL_CONF','/etc/imortal/openssl.cnf']
    return common+['--chdir','/test','--remount-ro','/','--']

NODE_PROBE=r"""import fs from 'node:fs';import os from 'node:os';import {spawnSync} from 'node:child_process';
let checks=0;const check=v=>{if(!v)throw Error('PACKAGED_NODE_NAMESPACE_PROBE_FAILED:'+checks);checks++;};
check(Object.keys(process.env).every(k=>['PATH','LANG','PWD','SSL_CERT_FILE','SSL_CERT_DIR','OPENSSL_CONF'].includes(k)));
const inaccessible=p=>{try{return !fs.existsSync(p);}catch(e){return e.code==='ERR_ACCESS_DENIED';}};
check(['/home','/root','/mnt','/etc/shadow','/bin/sh','/bin/bash','/usr/bin/bash','/usr/bin/curl'].every(inaccessible));
let readonly=false;try{fs.writeFileSync('/opt/imortal-receiver/forbidden','x');}catch(e){readonly=['ERR_ACCESS_DENIED','EROFS','EACCES'].includes(e.code);}check(readonly);
let child=false;try{const r=spawnSync('/usr/bin/node',['--version']);child=r.error?.code==='ERR_ACCESS_DENIED';}catch(e){child=e.code==='ERR_ACCESS_DENIED';}check(child);
let dynamic=false;try{Function('return 1')();}catch(e){dynamic=e instanceof EvalError;}check(dynamic);
check(Object.keys(os.networkInterfaces()).every(k=>k==='lo'));
const status=fs.readFileSync('/proc/self/status','utf8');check(/^CapEff:\s+0+$/m.test(status)&&/^NoNewPrivs:\s+1$/m.test(status));
const expected=new Set(EXPECTED);const mapped=fs.readFileSync('/proc/self/maps','utf8').split('\n').map(l=>l.match(/\s(\/[^ ]+)(?: \(deleted\))?$/)?.[1]).filter(p=>p&&!p.startsWith('/memfd:'));
check(mapped.length>0&&mapped.every(p=>expected.has(p)));
console.log(JSON.stringify({checks,version:process.version,executable:process.execPath,mapped_files:[...new Set(mapped)].sort()}));
"""

PYTHON_PROBE=r"""import sys,os,json,ctypes,socket
from pathlib import Path
checks=0
def check(value):
 global checks
 if not value:raise RuntimeError('PACKAGED_PYTHON_NAMESPACE_PROBE_FAILED:'+str(checks))
 checks+=1
check(set(os.environ)<={'PATH','LANG','PWD','LD_LIBRARY_PATH','SSL_CERT_FILE','SSL_CERT_DIR','OPENSSL_CONF','OPENSSL_MODULES'})
check(all(not Path(p).exists() for p in ('/home','/root','/mnt','/etc/shadow','/bin/sh','/bin/bash','/usr/bin/curl')))
readonly=False
try:Path('/opt/forbidden').write_text('x')
except OSError as e:readonly=e.errno in (13,30)
check(readonly)
check(sys.version_info[:3]>=(3,12,16) and sys.version_info[:2]==(3,12))
check(sys.executable=='/opt/imortal-python31216/bin/python3.12')
check({n for _,n in socket.if_nameindex()}<={'lo'})
status=Path('/proc/self/status').read_text();check('CapEff:\t0000000000000000' in status and 'NoNewPrivs:\t1' in status)
libc=ctypes.CDLL(None,use_errno=True);nested=libc.unshare(0x10000000);nested_errno=ctypes.get_errno()
check(nested==-1 and nested_errno in (1,28)) # EPERM or enforced ancestor namespace quota.
expected=set(EXPECTED);mapped=[]
for line in Path('/proc/self/maps').read_text().splitlines():
 fields=line.split(None,5)
 if len(fields)==6 and fields[5].startswith('/'):mapped.append(fields[5].removesuffix(' (deleted)'))
check(bool(mapped) and set(mapped)<=expected)
print(json.dumps(dict(checks=checks,version=sys.version.split()[0],executable=sys.executable,nested_namespace_denial_errno=nested_errno,mapped_files=sorted(set(mapped)))))
"""

def verify(candidate,output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_NAMESPACE_TEST_REQUIRED')
    for p in (candidate,output):
        if not p.is_absolute() or p.resolve()!=p or not p.is_relative_to(ROOT/'artifacts'):raise ValueError('CANONICAL_WORKSPACE_ARTIFACT_REQUIRED')
    if output.exists():raise ValueError('FRESH_OUTPUT_REQUIRED')
    sandbox_policy().reviewed_sandbox_digest() # fail before extraction/native work
    output.mkdir(mode=0o700)
    b=load('namespace_receiver_builder',Path(__file__).with_name('assemble_receiver_roots.py'))
    build=json.loads(b.read(candidate/'build-review.json'));manifest=json.loads(b.pinned(candidate/'manifest.json',build['manifest_sha256']));b.pinned(candidate/'receiver-roots.squashfs',build['image_sha256'])
    pins={Path(__file__).relative_to(ROOT).as_posix():b.sha(b.read(Path(__file__).resolve())),Path(b.__file__).relative_to(ROOT).as_posix():b.sha(b.read(Path(b.__file__).resolve()))};env={'PATH':'/usr/bin:/bin','LC_ALL':'C','IMORTAL_OPERATOR_FIXTURE_CANARY':'synthetic-only'}
    pins.update(sandbox_source_pins())
    probes={};node_runs=[]
    with tempfile.TemporaryDirectory(prefix='imortal-packaged-namespaces-') as tmp:
        temp=Path(tmp);temp.chmod(0o700);extracted=temp/'image'
        subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(candidate/'receiver-roots.squashfs')],check=True,capture_output=True,timeout=120,env=env);b.tree(extracted,manifest['files'],manifest['empty_directories'])
        nf=temp/'node-fixture';pf=temp/'python-fixture';nf.mkdir();pf.mkdir()
        for module,count in [('model-receiver-native-driver',27),('model-receiver-lease-bridge',24),('model-receiver-principal-binding',24)]:
            source=ROOT/'components/local-trading-agent/tests'/(module+'.test.mjs');raw=b.read(source);pins[source.relative_to(ROOT).as_posix()]=b.sha(raw)
            text=re.sub(r"\.\./src/([a-z0-9-]+\.mjs)",r'file:///opt/imortal-receiver/components/local-trading-agent/src/\1',raw.decode())
            (nf/(module+'.test.mjs')).write_text(text)
            node_runs.append(dict(module=module,expected=count))
        python_fixtures=fixture_sources(ROOT)
        for source,raw in python_fixtures.items():
            pins[source.relative_to(ROOT).as_posix()]=b.sha(raw);(pf/source.name).write_bytes(raw)
        node_expected=['/'+n.removeprefix('roots/node/') for n in manifest['files'] if n.startswith('roots/node/')]
        py_expected=['/'+n.removeprefix('roots/python/') for n in manifest['files'] if n.startswith('roots/python/')]
        (nf/'probe.mjs').write_text(NODE_PROBE.replace('EXPECTED',json.dumps(node_expected)))
        (pf/'probe.py').write_text(PYTHON_PROBE.replace('EXPECTED',repr(py_expected)))
        py_suite="""import sys,unittest,json
from pathlib import Path
app=Path('/opt/imortal-components/application');lib=Path('/opt/imortal-components/libraries');sys.path[:0]=[str(app),str(lib),'/test']
import imortal_model_principal as resolver,imortal_principal_projection as projection,cryptography
assert Path(resolver.__file__).parent==app and Path(projection.__file__).parent==app and Path(cryptography.__file__).is_relative_to(lib)
assert len(projection.projection_challenge(bytes(352),bytes(1112))['request_digest'])==32
result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromName('test_model_principal'))
loaded=[v for n,v in sys.modules.items() if n=='imortal_custody' or n.startswith('imortal_custody.')]
assert result.testsRun==21 and not result.skipped and loaded and all(str(v.__file__).startswith(str(app)+'/') and str(v.__file__).endswith('.so') for v in loaded)
print(json.dumps(dict(passed=result.wasSuccessful(),checks=21,custody_modules=len(loaded),version=sys.version.split()[0])))
sys.exit(not result.wasSuccessful())
"""
        (pf/'suite.py').write_text(py_suite)
        for fixture in (nf,pf):
            for path in fixture.iterdir():path.chmod(0o444)
        node_flags=['/usr/bin/node','--jitless','--disallow-code-generation-from-strings','--disable-proto=throw','--no-addons','--no-global-search-paths','--disable-sigusr1','--report-exclude-env','--report-exclude-network','--zero-fill-buffers','--permission','--allow-fs-read=/opt/imortal-receiver','--allow-fs-read=/test','--allow-fs-read=/etc/imortal','--allow-fs-read=/state','--allow-fs-write=/state','--use-openssl-ca','--openssl-shared-config','--openssl-config=/etc/imortal/openssl.cnf']
        node=command('node',extracted/'roots/node',nf,stage_sandbox(extracted/'roots/node',nf))
        python=command('python',extracted/'roots/python',pf,stage_sandbox(extracted/'roots/python',pf))+['/opt/imortal-python31216/bin/python3.12','-I','-B','-S','-X','pycache_prefix=/tmp/isolated-cache']
        for role,cmd in [('node',node+node_flags+['--allow-fs-read=/proc/self/status','--allow-fs-read=/proc/self/maps','/test/probe.mjs']),('python',python+['/test/probe.py'])]:
            result=subprocess.run(cmd,env=env,capture_output=True,text=True,timeout=45);(output/(role+'-probe.log')).write_text(result.stdout+result.stderr)
            if result.returncode:raise ValueError('PACKAGED_NAMESPACE_PROBE_FAILED:'+role)
            probes[role]=json.loads(result.stdout)
        for run in node_runs:
            result=subprocess.run(node+node_flags+['--experimental-test-isolation=none','--test','/test/'+run['module']+'.test.mjs'],env=env,capture_output=True,text=True,timeout=120)
            (output/(run['module']+'.tap')).write_text(result.stdout+result.stderr)
            if result.returncode or not re.search(r'^# pass '+str(run['expected'])+r'$',result.stdout,re.M) or not re.search(r'^# skipped 0$',result.stdout,re.M):raise ValueError('PACKAGED_NODE_NAMESPACE_TEST_FAILED:'+run['module'])
        result=subprocess.run(python+['/test/suite.py'],env=env,capture_output=True,text=True,timeout=180);(output/'python-tests.log').write_text(result.stdout+result.stderr)
        if result.returncode:raise ValueError('PACKAGED_PYTHON_NAMESPACE_TEST_FAILED')
        py_result=json.loads(result.stdout.strip().splitlines()[-1]);assert py_result['passed'] is True
        b.tree(extracted,manifest['files'],manifest['empty_directories'])
        for source,h in pins.items():b.pinned(ROOT/source,h)
    b.pinned(candidate/'receiver-roots.squashfs',build['image_sha256'])
    report=dict(scope='packaged-node-python-kernel-namespace-software-diagnostic-only',image_sha256=build['image_sha256'],manifest_sha256=build['manifest_sha256'],source_sha256=pins,node_tests=75,python_tests=21,total_runtime_tests=96,namespace_probes=probes,python_observation=py_result,node_test_files=3,python_public_fixture_files=len(python_fixtures),host_project_home_or_libraries_mounted=False,inherited_environment_cleared=True,public_network_available=False,packaged_interpreters_and_libraries_executed=True,node_permission_and_no_codegen_flags_tested=True,full_production_interpreter_configuration_accepted=False,test_only_fixture_and_probe_read_allowances_used=True,production_launcher_linked=False,cgroup_and_whole_group_retirement_accepted=False,hardware_attestation_verified=False,actual_services_accepted=False,full_identifier_obfuscation=False,all_five_platforms_accepted=False,credentials_accessed=False,cloud_resources_modified=False,trading_model_modified=False,production_ready=False,live_signing_enabled=False)
    (output/'review.json').write_text(json.dumps(report,indent=2)+'\n');return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--candidate',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();print(json.dumps(verify(args.candidate,args.output)))
