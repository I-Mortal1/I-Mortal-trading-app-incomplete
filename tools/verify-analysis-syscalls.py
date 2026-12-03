"""I_Mortal non-root operator-only syscall diagnostic; never an app/model tool.

Builds a fresh filter outside the unchanged image and tests it before Node starts.
This preload bootstrap is diagnostic only, not measured native admission.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import signal
from pathlib import Path, PurePosixPath
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SAFE={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
DIAGNOSTIC_SOURCE_PINS={
    'components/analysis-worker-containment/analysis_syscalls.c':'12efaaf247fcf4c7697efd81c5d07a4cd96f02b1e28f38874ecd0de621256349',
    'components/analysis-worker-containment/syscall_probe.c':'930a58c6a12c392923e2fc93c1f63d8a7b73c712d718005595fe7a91ae90510c',
}


def verify_native_result(row,uid):
    """Exact reviewed public diagnostic result, never runtime admission."""
    if (type(row)is not dict or set(row)!={'checks','thread_created_and_inherited_filter','uid'}
        or type(uid)is not int or uid<=0
        or type(row['checks'])is not int or row['checks']!=42
        or row['thread_created_and_inherited_filter']is not True
        or type(row['uid'])is not int or row['uid']!=uid):
        raise ValueError('EXACT_REVIEWED_NATIVE_DIAGNOSTIC_REQUIRED')


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    out=parser.parse_args().output.absolute()
    if os.name!='posix' or os.geteuid()==0:raise ValueError('NONROOT_LINUX_DIAGNOSTIC_REQUIRED')
    if out.exists() or out.parent.resolve()!=out.parent or not out.is_relative_to(ROOT/'artifacts'):raise ValueError('FRESH_CANONICAL_ARTIFACT_REQUIRED')
    builder=load('syscall_image_reader',ROOT/'tools/release-hardening/assemble_receiver_roots.py')
    previous=load('syscall_probe_reader',ROOT/'tools/verify-analysis-worker-containment.py')
    policy=load('syscall_namespace_policy',ROOT/'components/analysis-worker-containment/namespace_policy.py')
    policy.reviewed_sandbox_digest()  # fixed public dependency preflight before native work
    pins={}

    def read(name,expected=None):
        if type(name)is not str or not name or len(name)>2048 or '\\'in name or ':'in name or any(ord(c)<32 for c in name):raise ValueError('PUBLIC_INPUT_REQUIRED')
        relative=PurePosixPath(name)
        if (relative.is_absolute() or str(relative)!=name or '..'in relative.parts
                or relative.parts[0]not in ('artifacts','components','tools','scripts','deployment')
                or any(p.lower()in('.git','credentials','secrets','private-review','protected security','node_modules')or p.lower().startswith('.env')or p.lower().endswith(('.key','.p12','.pfx'))for p in relative.parts)):raise ValueError('PUBLIC_INPUT_REQUIRED')
        path=ROOT/name
        if path.resolve()!=path or not path.is_relative_to(ROOT):raise ValueError('CANONICAL_PUBLIC_INPUT_REQUIRED')
        raw=builder.read(path);digest=hashlib.sha256(raw).hexdigest()
        if expected is not None and digest!=expected or name in pins and pins[name]!=digest:raise ValueError('INPUT_CHANGED')
        pins[name]=digest;return raw

    plan=json.loads(read(previous.PLAN))
    if any(plan[k]is not False for k in ('production_ready','live_signing_enabled','credential_enrollment_enabled')):raise ValueError('UNAPPROVED_DIAGNOSTIC_ONLY')
    image=read(plan['candidate'],plan['image_sha256'])
    manifest=json.loads(read(plan['manifest'],plan['manifest_sha256']))
    if len(manifest['files'])!=1157:raise ValueError('EXACT_IMAGE_REQUIRED')
    for name,expected in manifest['input_sha256'].items():read(name,expected)
    sources=['components/analysis-worker-containment/analysis_syscalls.c','components/analysis-worker-containment/syscall_probe.c']
    for name in sources+[Path(__file__).relative_to(ROOT).as_posix(),Path(previous.__file__).relative_to(ROOT).as_posix(),Path(policy.__file__).relative_to(ROOT).as_posix()]:read(name)
    for name,expected in DIAGNOSTIC_SOURCE_PINS.items():read(name,expected)
    out.mkdir(mode=0o700)

    def run(args,label,env=SAFE,expected_exit=0):
        result=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,close_fds=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=60)
        (out/(label+'.log')).write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
        if result.returncode!=expected_exit:raise ValueError('SYSCALL_DIAGNOSTIC_FAILED:'+label+':'+str(result.returncode))
        return result

    with tempfile.TemporaryDirectory(prefix='I_Mortal-analysis-') as tmp:
        base=Path(tmp);base.chmod(0o700);fixture=base/'fixture';fixture.mkdir()
        guard=fixture/'I_Mortal-analysis-guard.so';native=fixture/'I_Mortal-syscall-probe'
        for name in sources:(base/Path(name).name).write_bytes(read(name))
        compiler=['/usr/bin/cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-Wl,-z,relro,-z,now,-z,noexecstack','-s']
        run(compiler+['-shared','-fPIC','-fvisibility=hidden',str(base/'analysis_syscalls.c'),'-o',str(guard)],'compile-guard')
        run(compiler+[str(base/'syscall_probe.c'),'-pthread','-o',str(native)],'compile-probe')
        guard.chmod(0o444);native.chmod(0o555)
        native_result=json.loads(run([str(native)],'native',dict(SAFE,LD_PRELOAD=str(guard))).stdout)
        verify_native_result(native_result,os.getuid())
        for abi in ('x32','i386'):run([str(native),abi],'abi-'+abi,dict(SAFE,LD_PRELOAD=str(guard)),expected_exit=-signal.SIGSYS)
        # Retain exact tested operator-only bytes for private artifact inspection.
        # These are diagnostic fixtures, not approved release packages/model tools.
        (out/'diagnostic-guard.so').write_bytes(guard.read_bytes())
        (out/'diagnostic-probe').write_bytes(native.read_bytes())
        snapshot=base/'image.squashfs';snapshot.write_bytes(image);extracted=base/'image'
        run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(snapshot)],'extract')
        builder.tree(extracted,manifest['files'],manifest['empty_directories'])
        expected=['/'+name.removeprefix('roots/node/')for name in manifest['files']if name.startswith('roots/node/')]+['/test/I_Mortal-analysis-guard.so']
        # Socket denial also blocks libuv's interface enumeration. Require that
        # exact denial here rather than allowing netlink sockets for this test.
        code=previous.PROBE.replace('EXPECTED_IMAGE_FILES',json.dumps(expected)).replace(
            "check(Object.keys(os.networkInterfaces()).every(name=>name==='lo'));",
            "let interfacesDenied=false;try{os.networkInterfaces();}catch(error){interfacesDenied=error.code==='ERR_SYSTEM_ERROR'&&error.info?.errno===1;}check(interfacesDenied);")
        probe=fixture/'probe.mjs';probe.write_text(code);probe.chmod(0o444)
        args=policy.command(extracted/'roots/node',fixture,policy.stage_reviewed_sandbox(extracted/'roots/node',fixture))
        # Add only a public fixed bootstrap library path. Constructor clears it
        # before Node JS, after installing the non-removable inherited filter.
        args=args[:-1]+['--setenv','LD_PRELOAD','/test/I_Mortal-analysis-guard.so','--']
        flags=policy.node_flags()+['--allow-fs-read=/proc/self/status','--allow-fs-read=/proc/self/maps','--allow-fs-read=/proc/self/fd/0','--allow-fs-read=/dev/null']
        node_result=json.loads(run(args+flags+['/test/probe.mjs','restricted'],'node').stdout)
        if node_result['checks']!=29 or not node_result['actual_packaged_conversation_completed']:raise ValueError('PACKAGED_RUNTIME_REQUIRED')
        builder.tree(extracted,manifest['files'],manifest['empty_directories'])
        guard_hash=hashlib.sha256(guard.read_bytes()).hexdigest()
    for name,expected in pins.items():builder.pinned(ROOT/name,expected)
    report=dict(title='I_Mortal staged analysis syscall diagnostic',source_sha256=pins,
                image=plan['candidate'],image_sha256=plan['image_sha256'],image_files_verified=1157,
                filter_sha256=guard_hash,native=native_result,node=node_result,
                filter_loaded_before_node_javascript=True,tsync_required=True,
                unsupported_x32_and_i386_abis_killed=True,clone3_denied_with_enosys=True,
                exact_pthread_clone_flags_only=True,other_syscalls_default_allow=True,
                diagnostic_preload_not_native_admission=True,resource_limits_combined_in_this_run=False,
                production_host_template_compatibility_accepted=False,
                platform_device_acceptance={k:False for k in ('windows','linux','android','ios','macos')},
                browser_accepted=False,production_ready=False,credential_enrollment_enabled=False,
                live_signing_enabled=False,full_identifier_obfuscation=False,
                application_runtime_bytes_changed=False,production_keys_accessed=False,
                cloud_resources_modified=False,protected_trading_model_modified=False,
                references=['https://docs.kernel.org/userspace-api/seccomp_filter.html','https://man7.org/linux/man-pages/man2/seccomp.2.html','https://man7.org/linux/man-pages/man2/clone.2.html'])
    with(out/'review.json').open('x',encoding='utf-8')as f:json.dump(report,f,indent=2);f.write('\n')
    print('I_Mortal syscall diagnostic passed; production DENY.')


if __name__=='__main__':main()
