"""I_Mortal metadata-first inode-binding/filter/resource operator diagnostic. No signing activation.

Creates only fenced disposable transient units. Every worker runs non-root.
Never expose this tool, systemd authority or the stress binary to an app/model.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import select
import subprocess
import sys
import tempfile
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
SAFE={'PATH':'/usr/bin:/bin','LC_ALL':'C'}


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    out=parser.parse_args().output.absolute()
    if os.name!='posix' or os.geteuid()!=0:raise ValueError('PRIVILEGED_OPERATOR_ONLY_NONROOT_WORKERS')
    if not hasattr(os,'pidfd_open'):raise ValueError('NATIVE_OPERATOR_PIDFD_SUPPORT_REQUIRED')
    if out.exists() or out.parent.resolve()!=out.parent or not out.is_relative_to(ROOT/'artifacts'):raise ValueError('FRESH_WORKSPACE_OUTPUT_REQUIRED')
    account=pwd.getpwnam('i_mortal');uid,gid=account.pw_uid,account.pw_gid
    if uid==0 or gid==0:raise ValueError('NONROOT_WORKER_REQUIRED')
    policy=load('analysis_resource_policy',ROOT/'components/analysis-worker-containment/resource_policy.py')
    namespace=load('analysis_namespace_policy',ROOT/'components/analysis-worker-containment/namespace_policy.py')
    namespace.reviewed_sandbox_digest()  # fixed public dependency preflight before native work
    probe_module=load('analysis_containment_probe',ROOT/'tools/verify-analysis-worker-containment.py')
    builder=load('analysis_image_reader',ROOT/'tools/release-hardening/assemble_receiver_roots.py')
    pins={};units=[];records=[];out.mkdir(mode=0o750)

    def read(name,expected=None):
        if type(name)is not str or not name or '\\'in name or ':'in name:raise ValueError('PUBLIC_INPUT_REQUIRED')
        path=PurePosixPath(name)
        if (path.is_absolute() or str(path)!=name or '..'in path.parts or path.parts[0]not in ('artifacts','components','tools','scripts','deployment')
                or any(p.lower()in('.git','credentials','secrets','private-review','protected security','node_modules')or p.lower().startswith('.env')or p.lower().endswith(('.key','.p12','.pfx'))for p in path.parts)
                or (ROOT/name).resolve()!=ROOT/name):raise ValueError('PUBLIC_INPUT_REQUIRED')
        raw=builder.read(ROOT/name);digest=hashlib.sha256(raw).hexdigest()
        if expected is not None and digest!=expected or name in pins and pins[name]!=digest:raise ValueError('PUBLIC_INPUT_CHANGED')
        pins[name]=digest;return raw

    def run(args,timeout=15):
        return subprocess.run(args,env=SAFE,stdin=subprocess.DEVNULL,close_fds=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=timeout)

    def show(unit):
        policy.validate_unit(unit)
        result=run(['/usr/bin/systemctl','show',unit,'--property=LoadState,Transient,ActiveState,Result,ControlGroup,User,Group,KillMode,OOMPolicy,Delegate,NoNewPrivileges,MainPID'])
        return dict(line.split('=',1)for line in result.stdout.splitlines()if '='in line)

    def stop(unit):
        policy.validate_unit(unit);result=run(['/usr/bin/systemctl','stop',unit],timeout=8)
        if result.returncode not in (0,5):raise ValueError('FIXTURE_STOP_FAILED')

    def line(process):
        data=b'';end=time.monotonic()+15
        while b'\n'not in data:
            if time.monotonic()>=end:raise ValueError('FIXTURE_READY_TIMEOUT')
            ready,_,_=select.select([process.stdout],[],[],max(0,end-time.monotonic()))
            if not ready:raise ValueError('FIXTURE_READY_TIMEOUT')
            chunk=os.read(process.stdout.fileno(),4096)
            if not chunk:raise ValueError('FIXTURE_ENDED_BEFORE_READY')
            data+=chunk
            if len(data)>65536:raise ValueError('FIXTURE_OUTPUT_LIMIT')
        return json.loads(data.split(b'\n',1)[0])

    def observe(unit):
        info=show(unit);group=info.get('ControlGroup','')
        if (info.get('Transient')!='yes' or info.get('User')not in(str(uid),'i_mortal') or info.get('KillMode')!='control-group'
                or info.get('OOMPolicy')!='kill' or info.get('Delegate')!='no' or info.get('NoNewPrivileges')!='yes'
                or group!='/system.slice/'+unit):raise ValueError('ACTUAL_UNIT_POLICY_REQUIRED')
        root=Path('/sys/fs/cgroup'+group)
        expected={'memory.max':'268435456','memory.swap.max':'0','pids.max':'128','memory.oom.group':'1'}
        for name,value in expected.items():
            if (root/name).read_text().strip()!=value:raise ValueError('ACTUAL_KERNEL_LIMIT_REQUIRED')
        cpu=(root/'cpu.max').read_text().split()
        if len(cpu)!=2 or int(cpu[0])*2!=int(cpu[1]):raise ValueError('ACTUAL_CPU_QUOTA_REQUIRED')
        return info

    def open_pids(group,pids):
        if type(pids)is not list or not pids or len(pids)>128 or len(set(pids))!=len(pids):raise ValueError('BOUNDED_FIXTURE_PIDS_REQUIRED')
        handles=[]
        try:
            for pid in pids:
                if type(pid)is not int or pid<=1:raise ValueError('FIXTURE_PID_REQUIRED')
                fd=os.pidfd_open(pid);handles.append(fd)
                if Path('/proc',str(pid),'cgroup').read_text().strip()!='0::'+group:raise ValueError('PID_CGROUP_BINDING_REQUIRED')
            return handles
        except BaseException:
            for fd in handles:os.close(fd)
            raise

    def exited(handles):
        poll=select.poll()
        for fd in handles:poll.register(fd,select.POLLIN)
        pending=set(handles);end=time.monotonic()+8
        while pending and time.monotonic()<end:
            for fd,_ in poll.poll(100):pending.discard(fd)
        if pending:raise ValueError('FIXTURE_DESCENDANTS_SURVIVED')

    def finish(process,unit,label,timeout=10):
        stdout,stderr=process.communicate(timeout=timeout)
        (out/(label+'.remaining.log')).write_bytes(stdout+stderr)
        return show(unit)

    def start(args,control=False):
        unit='I_Mortal-analysis-fixture-'+uuid.uuid4().hex+'.service'
        if show(unit).get('LoadState')not in (None,'not-found'):raise ValueError('FRESH_UNIT_REQUIRED')
        argv=policy.run_prefix(unit,uid,gid)+['--','/usr/bin/env','-i','PATH=/usr/bin:/bin','LC_ALL=C',*args]
        with open('/dev/null','rb',buffering=0)as readonly_input:
            process=subprocess.Popen(argv,env=SAFE,stdin=subprocess.PIPE if control else readonly_input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True)
        units.append((unit,process));return unit,process

    baseline_path='artifacts/I_Mortal-analysis-sealed-library-20261104/review.json'
    baseline=json.loads(read(baseline_path))
    if baseline['production_ready']is not False or baseline['worker_uid']!=uid:raise ValueError('LOCAL_BASELINE_REQUIRED')
    plan=json.loads(read('deployment/production-completion/I_Mortal-replay-build-input.pending.json'))
    image=read(plan['candidate'],baseline['image_sha256']);manifest=json.loads(read(plan['manifest'],baseline['manifest_sha256']))
    if len(manifest['files'])!=1157:raise ValueError('EXACT_IMAGE_REQUIRED')
    entry_bytes=read('artifacts/I_Mortal-analysis-sealed-library-20261104/I_Mortal-analysis-node',baseline['pinned_executable_sha256'])
    for path in (Path(__file__),Path(policy.__file__),Path(namespace.__file__),Path(builder.__file__)):
        read(path.relative_to(ROOT).as_posix())
    bridge_name='components/analysis-worker-containment/sealed_entry_bridge.c'
    bridge_source=read(bridge_name,baseline['source_sha256'][bridge_name]).decode()
    policy_name='components/analysis-worker-containment/entry_input_policy.h'
    policy_bytes=read(policy_name,baseline['source_sha256'][policy_name])
    marker='    char descriptor[64];'
    if bridge_source.count(marker)!=1:raise ValueError('EXACT_PAUSE_POINT_REQUIRED')
    # Test-only pause in a copied source; no production fault hook.
    injected='    printf("{\\"pause\\":\\"before-data-open\\",\\"uid\\":%u}\\n",(unsigned)getuid());fflush(stdout);if(raise(SIGSTOP)!=0)return 121;\n'
    variant='#define _GNU_SOURCE\n#include <signal.h>\n'+bridge_source.replace(marker,injected+marker)
    try:
        with tempfile.TemporaryDirectory(prefix='I_Mortal-analysis-')as temporary:
            base=Path(temporary);base.chmod(0o700);snapshot=base/'image.squashfs';snapshot.write_bytes(image);extracted=base/'image'
            result=run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(snapshot)],120)
            if result.returncode:raise ValueError('IMAGE_EXTRACTION_FAILED')
            builder.tree(extracted,manifest['files'],manifest['empty_directories']);fixture=base/'fixture';fixture.mkdir()
            (base/'entry_input_policy.h').write_bytes(policy_bytes)
            header='static const unsigned char I_Mortal_pinned_entry_digest[32]={'+','.join('0x'+baseline['pinned_executable_sha256'][i:i+2]for i in range(0,64,2))+'};\n'
            (base/'pinned_entry_digest.h').write_text(header)
            source=base/'race.c';source.write_text(variant);(out/'diagnostic-race-variant.c').write_text(variant)
            executable=fixture/'I_Mortal-path-swap-fixture'
            result=run(['/usr/bin/cc','-std=c11','-O2','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-fPIE','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-s',str(source),'-lcrypto','-o',str(executable)],60)
            (out/'compile.log').write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
            if result.returncode:raise ValueError('RACE_FIXTURE_BUILD_FAILED')
            executable.chmod(0o555);(out/'diagnostic-race-fixture').write_bytes(executable.read_bytes())
            entry=fixture/'I_Mortal-analysis-node';entry.write_bytes(entry_bytes);entry.chmod(0o555)
            flags=namespace.node_flags()[1:]+['--allow-fs-read=/proc/self/status','--allow-fs-read=/proc/self/maps','--allow-fs-read=/proc/self/fd/0','--allow-fs-read=/dev/null','/test/probe.mjs','restricted']
            argv=namespace.command(extracted/'roots/node',fixture,namespace.stage_reviewed_sandbox(extracted/'roots/node',fixture))+['/test/I_Mortal-path-swap-fixture']+flags
            os.chown(base,uid,gid);unit,process=start(argv);payload=line(process);info=observe(unit)
            if payload!={'pause':'before-data-open','uid':uid}:raise ValueError('PRE_DATA_OPEN_PAUSE_REQUIRED')
            pids=[int(p)for p in Path('/sys/fs/cgroup'+info['ControlGroup'],'cgroup.procs').read_text().split()];handles=open_pids(info['ControlGroup'],pids)
            try:
                end=time.monotonic()+5;stopped=[]
                while time.monotonic()<end:
                    stopped=[pid for pid in pids if any(line.startswith('State:')and'T'in line for line in Path('/proc',str(pid),'status').read_text().splitlines())]
                    if stopped:break
                    time.sleep(0.01)
                if not stopped:raise ValueError('KERNEL_STOP_NOT_OBSERVED')
                original=fixture/'I_Mortal-public-original';entry.rename(original);os.mkfifo(entry,0o444)
                result=run(['/usr/bin/systemctl','kill','--kill-whom=all','--signal=SIGCONT',unit])
                if result.returncode:raise ValueError('FENCED_RESUME_FAILED')
                stdout,stderr=process.communicate(timeout=8);(out/'remaining.log').write_bytes(stdout+stderr)
                if process.returncode!=121 or stdout:raise ValueError('PATH_SWAP_NOT_REJECTED')
                exited(handles);entry.unlink();original.rename(entry)
                group=Path('/sys/fs/cgroup'+info['ControlGroup'])
                if group.exists()and'populated 1'in(group/'cgroup.events').read_text():raise ValueError('RACE_GROUP_NOT_EMPTY')
                builder.tree(extracted,manifest['files'],manifest['empty_directories'])
                records.append(dict(unit=unit,case='readable-fifo-path-swap-after-metadata',paused_before_data_open=True,stopped_process_observed=True,exit=121,javascript_result_produced=False,pidfd_all_exited=True,cgroup_empty=True))
            finally:
                for fd in handles:os.close(fd)
    finally:
        cleanup=[]
        for unit,process in units:
            before=show(unit);group=before.get('ControlGroup','')
            try:stop(unit)
            except Exception:run(['/usr/bin/systemctl','kill','--kill-whom=all','--signal=SIGKILL',unit])
            if process.poll()is None:
                try:process.communicate(timeout=8)
                except subprocess.TimeoutExpired:process.kill();process.communicate(timeout=5)
            run(['/usr/bin/systemctl','reset-failed',unit]);after=show(unit)
            empty=True
            if group:
                target=Path('/sys/fs/cgroup'+group)
                empty=not target.exists()or 'populated 1'not in(target/'cgroup.events').read_text()
            retired=empty and after.get('ActiveState')not in('active','activating','deactivating')
            cleanup.append(dict(unit=unit,retired=retired,load_state=after.get('LoadState'),active_state=after.get('ActiveState')))
        (out/'cleanup.json').write_text(json.dumps(dict(units=cleanup,cleanup_requested=True,all_retired_verified=all(row['retired']for row in cleanup)),indent=2)+'\n')
        if not all(row['retired']for row in cleanup):raise ValueError('FIXTURE_CLEANUP_NOT_VERIFIED')
    for name,digest in pins.items():builder.pinned(ROOT/name,digest)
    report=dict(title='I_Mortal deterministic candidate path-swap diagnostic',source_sha256=pins,cases=records,
                candidate_source_fault_hook_in_production=False,public_test_variant_only=True,worker_uid=uid,
                image_sha256=baseline['image_sha256'],production_ready=False,live_signing_enabled=False,
                credential_enrollment_enabled=False,independent_approval=False,cloud_resources_modified=False,production_keys_accessed=False,protected_trading_model_modified=False)
    with(out/'review.json').open('x',encoding='utf-8')as f:json.dump(report,f,indent=2);f.write('\n')
    print('I_Mortal deterministic path-swap fixture rejected replacement before JavaScript; production DENY.')


if __name__=='__main__':main()
