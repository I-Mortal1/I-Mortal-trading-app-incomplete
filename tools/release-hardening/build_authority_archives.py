"""Private review archives and dependency inventory, never release admission.

Fixed trusted operator entry; no app/model tool or source publication. Requires
the installed offline Go toolchain. Archives are NOT obfuscated or executables.
"""
import concurrent.futures,hashlib,json,os,subprocess,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
MODULE=ROOT/'components/provider-bridge-authority'
OUT=ROOT/'artifacts/authority-archive-inventory-20261102'
TARGETS={'windows-amd64':('windows','amd64'),'linux-amd64':('linux','amd64'),
         'android-arm64':('android','arm64'),'ios-arm64':('ios','arm64'),
         'macos-arm64':('darwin','arm64'),'macos-amd64':('darwin','amd64')}

def objects(raw):
    decoder=json.JSONDecoder();at=0;result=[]
    while at<len(raw):
        while at<len(raw) and raw[at].isspace():at+=1
        if at==len(raw):break
        obj,end=decoder.raw_decode(raw,at);result.append(obj);at=end
    return result

def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    assert os.name=='posix' and os.geteuid()!=0
    env=dict(os.environ,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
    def run(args,target_env=None):
        p=subprocess.run(['/usr/bin/go',*args],cwd=MODULE,env=target_env or env,capture_output=True,text=True,timeout=180)
        if p.returncode:raise RuntimeError('AUTHORITY_ARCHIVE_CHECK_FAILED:'+p.stderr[-2000:])
        return p.stdout
    toolchain=run(['version']).strip();assert toolchain.startswith('go version go1.26.8 ')
    run(['mod','verify']);OUT.mkdir(exist_ok=True)
    def selected(goos,arch):
        e=dict(env,GOOS=goos,GOARCH=arch);packages=objects(run(['list','-deps','-json','.'],e));files={};modules={}
        for package in packages:
            module=package.get('Module',{})
            if module.get('Version'):modules[module['Path']]=module['Version']
            if not package.get('ImportPath','').startswith('imortal.local/'):continue
            directory=Path(package['Dir'])
            for kind in ('GoFiles','CgoFiles','CFiles','CXXFiles','HFiles','SFiles','SysoFiles','EmbedFiles'):
                for name in package.get(kind,[]):
                    path=directory/name
                    assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT.resolve())
                    relative=path.relative_to(ROOT).as_posix()
                    assert relative.startswith(('components/provider-bridge-authority/','components/tee-channel/')) and not relative.endswith('_test.go')
                    files[relative]={'size':path.stat().st_size,'sha256':digest(path)}
        assert files and len(files)<1024
        return e,dict(sorted(files.items())),dict(sorted(modules.items()))
    def build(item):
        name,(goos,arch)=item;e,files,modules=selected(goos,arch)
        with tempfile.TemporaryDirectory(prefix='imortal-authority-archive-') as tmp:
            outputs=[]
            for attempt in range(2):
                path=Path(tmp)/(str(attempt)+'.a')
                run(['build','-trimpath','-buildvcs=false','-buildmode=archive','-o',str(path),'.'],e)
                data=path.read_bytes();assert data.startswith(b'!<arch>\n') and str(ROOT).encode() not in data
                outputs.append(data)
            assert outputs[0]==outputs[1]
            assert selected(goos,arch)[1:]==(files,modules)
            archive=OUT/(name+'.review-only.a');archive.write_bytes(outputs[0])
        return name,dict(goos=goos,goarch=arch,first_party_files=files,external_modules=modules,
            archive_sha256=digest(archive),archive_size=archive.stat().st_size,
            two_build_invocations_match=True,independent_uncached_compilations=False,
            archive_is_executable=False,dependencies_packaged=False,identifier_obfuscation=False,
            final_client_accepted=False,production_ready=False)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        results=dict(pool.map(build,TARGETS.items()))
    control_files=set(n for n in results['linux-amd64']['first_party_files'] if '/control_host_' in n)
    required=['admission','approval','exact_policy','replay_gate','current_gate','nonce_directory_linux','nonce_fence_linux']
    assert all('components/provider-bridge-authority/control_host_'+n+'.go' in control_files for n in required)
    report=dict(scope='six-cross-target-library-archives-not-platform-or-release-acceptance',toolchain=toolchain,
        targets=results,installed_module_integrity_verified=True,all_five_platform_package_compiles=True,
        production_test_code_excluded=True,source_sha256={
            'tools/release-hardening/build_authority_archives.py':digest(Path(__file__)),
            'components/provider-bridge-authority/go.mod':digest(MODULE/'go.mod'),
            'components/provider-bridge-authority/go.sum':digest(MODULE/'go.sum')},
        identifier_obfuscation=False,complete_runtime_image=False,deployable_authority_service=False,
        archive_installed=False,final_clients_or_hardware_accepted=False,production_ready=False,live_signing_enabled=False)
    (OUT/'review.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(targets=len(results),selected_linux_control_files=len(control_files),production_ready=False)))

if __name__=='__main__':main()
