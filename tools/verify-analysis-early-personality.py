"""I_Mortal sealed symbol-offset/filter/resource operator diagnostic. No signing activation.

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

    plan=json.loads(read('deployment/production-completion/I_Mortal-replay-build-input.pending.json'))
    if any(plan.get(name)is not False for name in ('production_ready','live_signing_enabled','credential_enrollment_enabled')):raise ValueError('UNAPPROVED_IMAGE_ONLY')
    image=read(plan['candidate'],plan['image_sha256']);manifest=json.loads(read(plan['manifest'],plan['manifest_sha256']))
    if len(manifest['files'])!=1157:raise ValueError('EXACT_IMAGE_REQUIRED')
    for name,digest in manifest['input_sha256'].items():read(name,digest)
    for path in (Path(__file__),Path(policy.__file__),Path(namespace.__file__),Path(probe_module.__file__),Path(builder.__file__),ROOT/'components/analysis-worker-containment/resource_probe.c',ROOT/'components/analysis-worker-containment/test_resource_policy.py'):
        read(path.relative_to(ROOT).as_posix())
    guard_report=json.loads(read('artifacts/I_Mortal-analysis-syscalls-20261104-r3/review.json'))
    for name,digest in guard_report['source_sha256'].items():read(name,digest)

    for name in ('components/analysis-worker-containment/direct_node_entry.c','components/analysis-worker-containment/test_filter_install_denial.h','components/analysis-worker-containment/sealed_entry_bridge.c','components/analysis-worker-containment/entry_input_policy.h','components/analysis-worker-containment/sealed_node_library.h','components/analysis-worker-containment/node_symbol_owner.h'):
        read(name)
    try:
        with tempfile.TemporaryDirectory(prefix='I_Mortal-resource-')as temporary:
            base=Path(temporary);base.chmod(0o700);os.chown(base,uid,gid)
            binary=base/'probe'
            command=['/usr/bin/cc','-std=c11','-O2','-g0','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-fPIE','-pie','-Wl,-z,relro,-z,now,-z,noexecstack',str(ROOT/'components/analysis-worker-containment/resource_probe.c'),'-o',str(binary)]
            result=run(command,60);(out/'compile.log').write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
            if result.returncode:raise ValueError('STRESS_FIXTURE_BUILD_FAILED')
            binary.chmod(0o555)
            unit,process=start([str(binary),'bounds']);payload=line(process)
            (out/'bounds.probe.json').write_text(json.dumps(payload,indent=2)+'\n')
            if not all(payload.get(k)is True for k in ('fd_denied','pids_denied','cpu_throttled'))or payload['uid']!=uid:raise ValueError('KERNEL_STRESS_INVARIANTS_FAILED')
            tail=finish(process,unit,'bounds')
            if process.returncode!=0:raise ValueError('BOUNDS_FIXTURE_FAILED')
            records.append(dict(unit=unit,probe=payload,result=tail.get('Result'),case='limits'))
            for mode in ('retire','oom'):
                unit,process=start([str(binary),mode],control=mode=='oom');payload=line(process);info=observe(unit)
                (out/(mode+'.probe.json')).write_text(json.dumps(payload,indent=2)+'\n')
                if payload['uid']!=uid or payload['group']!=info['ControlGroup']:raise ValueError('WORKER_IDENTITY_REQUIRED')
                handles=open_pids(info['ControlGroup'],payload['pids'])
                try:
                    if mode=='retire':
                        if payload.get('grandchild_setsid')is not True:raise ValueError('DETACHED_DESCENDANT_REQUIRED')
                        started=time.monotonic();stop(unit);duration=time.monotonic()-started
                    else:
                        process.stdin.write(b'G');process.stdin.flush();process.stdin.close();process.stdin=None;duration=None
                    exited(handles);tail=finish(process,unit,mode)
                    if mode=='oom'and tail.get('Result')!='oom-kill':raise ValueError('ACTUAL_CGROUP_OOM_REQUIRED')
                    group_path=Path('/sys/fs/cgroup'+info['ControlGroup'])
                    if group_path.exists()and 'populated 1'in(group_path/'cgroup.events').read_text():raise ValueError('CGROUP_NOT_EMPTY')
                    records.append(dict(unit=unit,probe=payload,actual_policy=info,case=mode,result=tail.get('Result'),pidfd_all_exited=True,cgroup_empty=True,stop_elapsed_seconds=duration))
                finally:
                    for fd in handles:os.close(fd)
        with tempfile.TemporaryDirectory(prefix='I_Mortal-analysis-')as temporary:
            base=Path(temporary);base.chmod(0o700);snapshot=base/'image.squashfs';snapshot.write_bytes(image);extracted=base/'image'
            result=run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(snapshot)],120)
            if result.returncode:raise ValueError('IMAGE_EXTRACTION_FAILED')
            builder.tree(extracted,manifest['files'],manifest['empty_directories']);fixture=base/'fixture';fixture.mkdir()
            for name in ('direct_node_entry.c','analysis_syscalls.c','test_filter_install_denial.h','sealed_entry_bridge.c','entry_input_policy.h','sealed_node_library.h','node_symbol_owner.h'):
                (base/name).write_bytes(read('components/analysis-worker-containment/'+name))
            initial=read('artifacts/I_Mortal-analysis-early-personality-20261104-review/initial_filter.c')
            (base/'analysis_syscalls.c').write_bytes(initial)
            (out/'diagnostic-initial-filter.c').write_bytes(initial)
            for leaf in ('memory_policy.h','memory_probe.h'):
                public=read('artifacts/I_Mortal-analysis-early-personality-20261104-review/'+leaf)
                (base/leaf).write_bytes(public);(out/leaf).write_bytes(public)
            diagnostic=(base/'direct_node_entry.c').read_text()
            include='#include "node_symbol_owner.h"'
            diagnostic=diagnostic.replace(include,include+'\n#include "memory_policy.h"\n#include "memory_probe.h"')
            point='    void *symbol=dlsym(library,"_ZN4node5StartEiPPc");'
            lock='    struct I_Mortal_memory_probe I_Mortal_probe;if(!I_Mortal_prepare_memory_probe(&I_Mortal_probe) || !I_Mortal_lock_memory() || !I_Mortal_check_memory_probe(&I_Mortal_probe))_exit(129);\n'
            if diagnostic.count(point)!=1:raise ValueError('EXACT_POSTLOAD_EXPERIMENT_POINT_REQUIRED')
            diagnostic=diagnostic.replace(point,lock+point)
            (base/'direct_node_entry.c').write_text(diagnostic)
            (out/'diagnostic-memory-locked-entry.c').write_text(diagnostic)
            node_meta=manifest['files']['roots/node/lib/x86_64-linux-gnu/libnode.so.127']
            if type(node_meta['size'])is not int or not 0<node_meta['size']<=128*1024*1024 or not builder.HEX.fullmatch(node_meta['sha256']):raise ValueError('BOUNDED_PUBLIC_LIBRARY_PIN_REQUIRED')
            node_header='static const off_t I_Mortal_node_library_size='+str(node_meta['size'])+';\nstatic const unsigned char I_Mortal_node_library_digest[32]={'+','.join('0x%02x'%v for v in bytes.fromhex(node_meta['sha256']))+'};\n'
            (base/'pinned_node_library.h').write_text(node_header);(out/'pinned_node_library.h').write_text(node_header)
            entry=fixture/'I_Mortal-analysis-node';failure=fixture/'I_Mortal-analysis-install-denied'
            compiler=['/usr/bin/cc','-std=c11','-O2','-Wall','-Wextra','-Wpedantic','-Werror','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-fPIE','-pie','-Wl,-z,relro,-z,now,-z,noexecstack','-s']
            for label,target,extra in [('normal',entry,[]),('failure',failure,['-include',str(base/'test_filter_install_denial.h')])]:
                result=run(compiler+extra+[str(base/'direct_node_entry.c'),'-ldl','-lcrypto','-o',str(target)],60)
                (out/('compile-entry-'+label+'.log')).write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
                if result.returncode:raise ValueError('DIRECT_ENTRY_BUILD_FAILED')
                target.chmod(0o555);(out/target.name).write_bytes(target.read_bytes())
            wrong_symbol=fixture/'I_Mortal-analysis-wrong-symbol'
            symbol_source=read('components/analysis-worker-containment/direct_node_entry.c').decode()
            original='    void *symbol=dlsym(library,"_ZN4node5StartEiPPc");'
            gate='    if(!node_symbol_owned(library,symbol,library_fd,library_path)){close(library_fd);return 127;}'
            if symbol_source.count(original)!=1 or symbol_source.count(gate)!=1:raise ValueError('EXACT_SYMBOL_FAULT_POINT_REQUIRED')
            symbol_source=symbol_source.replace(original,'    void *symbol=dlsym(library,"EVP_sha256");if(!symbol){close(library_fd);return 124;}')
            symbol_source=symbol_source.replace(gate,'    if(!node_symbol_owned(library,symbol,library_fd,library_path)){fputs("I_Mortal_symbol_provenance_rejected\\n",stderr);close(library_fd);return 127;}')
            fault_source=base/'wrong-symbol.c';fault_source.write_text(symbol_source);(out/'diagnostic-wrong-symbol.c').write_text(symbol_source)
            result=run(compiler+[str(fault_source),'-ldl','-lcrypto','-o',str(wrong_symbol)],60)
            (out/'compile-entry-wrong-symbol.log').write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
            if result.returncode:raise ValueError('WRONG_SYMBOL_FIXTURE_BUILD_FAILED')
            wrong_symbol.chmod(0o555);(out/wrong_symbol.name).write_bytes(wrong_symbol.read_bytes())
            wrong_offset=fixture/'I_Mortal-analysis-wrong-offset'
            offset_source=read('components/analysis-worker-containment/direct_node_entry.c').decode()
            gate='    if(!node_symbol_owned(library,symbol,library_fd,library_path)){close(library_fd);return 127;}'
            if offset_source.count(gate)!=1:raise ValueError('EXACT_OFFSET_FAULT_POINT_REQUIRED')
            offset_source=offset_source.replace(gate,'    long I_Mortal_page_size=sysconf(_SC_PAGESIZE);if(I_Mortal_page_size<1 || (I_Mortal_page_size&(I_Mortal_page_size-1)))return 124;void *I_Mortal_page=(void *)((uintptr_t)symbol&~((uintptr_t)I_Mortal_page_size-1));if(mmap(I_Mortal_page,(size_t)I_Mortal_page_size,PROT_READ|PROT_EXEC,MAP_PRIVATE|MAP_FIXED,library_fd,0)!=I_Mortal_page)return 124;\n'+'    if(!node_symbol_owned(library,symbol,library_fd,library_path)){fputs("I_Mortal_symbol_offset_rejected\\n",stderr);close(library_fd);return 127;}')
            offset_file=base/'wrong-offset.c';offset_file.write_text(offset_source);(out/'diagnostic-wrong-offset.c').write_text(offset_source)
            result=run(compiler+[str(offset_file),'-ldl','-lcrypto','-o',str(wrong_offset)],60)
            (out/'compile-entry-wrong-offset.log').write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
            if result.returncode:raise ValueError('WRONG_OFFSET_FIXTURE_BUILD_FAILED')
            wrong_offset.chmod(0o555);(out/wrong_offset.name).write_bytes(wrong_offset.read_bytes())
            second_stage_entries={}
            prototype=(base/'memory_policy.h').read_text()
            for label in ('mdwe-set','mdwe-readback','seccomp-error','seccomp-positive','extra-thread'):
                marker='I_Mortal_second_stage_'+label+'\n'
                policy_fault=prototype
                helper='static int I_Mortal_injected_result(void){fputs('+json.dumps(marker)+',stderr);fflush(stderr);errno=EPERM;return '+('0' if label=='mdwe-readback' else '17' if label=='seccomp-positive' else '-1')+';}\n'
                if label in ('mdwe-set','mdwe-readback'):
                    point='prctl(PR_SET_MDWE,PR_MDWE_REFUSE_EXEC_GAIN,0L,0L,0L)' if label=='mdwe-set' else 'prctl(PR_GET_MDWE,0L,0L,0L,0L)'
                    if policy_fault.count(point)!=1:raise ValueError('EXACT_MDWE_FAILURE_POINT_REQUIRED')
                    policy_fault=helper+policy_fault.replace(point,'I_Mortal_injected_result()')
                elif label in ('seccomp-error','seccomp-positive'):
                    point='return syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_TSYNC,&program)==0;'
                    if policy_fault.count(point)!=1:raise ValueError('EXACT_TSYNC_FAILURE_POINT_REQUIRED')
                    policy_fault=helper+policy_fault.replace(point,'(void)program;return I_Mortal_injected_result()==0;')
                else:
                    point='if(found || strcmp(entry->d_name,expected)){valid=0;break;}'
                    if policy_fault.count(point)!=1:raise ValueError('EXACT_THREAD_REJECTION_POINT_REQUIRED')
                    policy_fault=policy_fault.replace(point,'if(found || strcmp(entry->d_name,expected)){fputs('+json.dumps(marker)+',stderr);fflush(stderr);valid=0;break;}')
                header='memory-fault-'+label+'.h'
                (base/header).write_text(policy_fault);(out/header).write_text(policy_fault)
                fault=(base/'direct_node_entry.c').read_text().replace('#include "memory_policy.h"','#include "'+header+'"')
                if label=='extra-thread':
                    prefix='\n#include <pthread.h>\nstatic pthread_barrier_t I_Mortal_ready;static void *I_Mortal_waiting_thread(void *unused){(void)unused;pthread_barrier_wait(&I_Mortal_ready);for(;;)pause();return NULL;}\n'
                    fault=fault.replace('int main(int argc,char **argv) {',prefix+'int main(int argc,char **argv) {')
                    point='    struct I_Mortal_memory_probe I_Mortal_probe;'
                    if fault.count(point)!=1:raise ValueError('EXACT_THREAD_FAULT_POINT_REQUIRED')
                    fault=fault.replace(point,'    pthread_t I_Mortal_child;if(pthread_barrier_init(&I_Mortal_ready,NULL,2)!=0 || pthread_create(&I_Mortal_child,NULL,I_Mortal_waiting_thread,NULL)!=0)_exit(124);pthread_barrier_wait(&I_Mortal_ready);\n'+point)
                target=fixture/('I_Mortal-second-stage-'+label)
                fault_file=base/('second-stage-'+label+'.c');fault_file.write_text(fault)
                (out/('diagnostic-second-stage-'+label+'.c')).write_text(fault)
                result=run(compiler+['-pthread',str(fault_file),'-ldl','-lcrypto','-o',str(target)],60)
                (out/('compile-second-stage-'+label+'.log')).write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
                if result.returncode:raise ValueError('SECOND_STAGE_FAULT_BUILD_FAILED:'+label)
                target.chmod(0o555);(out/target.name).write_bytes(target.read_bytes())
                second_stage_entries[label]=target
            entry_digest=hashlib.sha256(entry.read_bytes()).digest()
            bridges={}
            for label,digest_bytes in [('sealed',entry_digest),('wrong-digest',bytes([entry_digest[0]^1])+entry_digest[1:]),('copy-tamper',entry_digest),('wrong-symbol',hashlib.sha256(wrong_symbol.read_bytes()).digest()),('wrong-offset',hashlib.sha256(wrong_offset.read_bytes()).digest()),*[(label,hashlib.sha256(target.read_bytes()).digest()) for label,target in second_stage_entries.items()]]:
                build=base/('bridge-'+label);build.mkdir()
                header='static const unsigned char I_Mortal_pinned_entry_digest[32]={'+','.join('0x%02x'%v for v in digest_bytes)+'};\n'
                (build/'pinned_entry_digest.h').write_text(header)
                (out/('entry-digest-'+label+'.h')).write_text(header)
                source_text=read('components/analysis-worker-containment/sealed_entry_bridge.c').decode()
                if label=='copy-tamper':
                    anchor='    if(fchmod(output,0500)'
                    gate='    if(!sealed_copy_matches(output,before.st_size))goto done;'
                    if source_text.count(anchor)!=1 or source_text.count(gate)!=1:raise ValueError('EXACT_FAULT_POINT_REQUIRED')
                    source_text=source_text.replace(anchor,'    unsigned char I_Mortal_fault_byte; if(pread(output,&I_Mortal_fault_byte,1,before.st_size-1)!=1)goto done;I_Mortal_fault_byte^=1;if(pwrite(output,&I_Mortal_fault_byte,1,before.st_size-1)!=1)goto done;\n'+anchor).replace(gate,'    if(!sealed_copy_matches(output,before.st_size)){fputs("I_Mortal_sealed_copy_rejected\\n",stderr);goto done;}')
                    (out/'diagnostic-copy-tamper.c').write_text(source_text)
                (build/'sealed_entry_bridge.c').write_text(source_text)
                (build/'entry_input_policy.h').write_bytes(read('components/analysis-worker-containment/entry_input_policy.h'))
                bridge=fixture/('I_Mortal-entry-'+label)
                result=run(compiler+[str(build/'sealed_entry_bridge.c'),'-lcrypto','-o',str(bridge)],60)
                (out/('compile-bridge-'+label+'.log')).write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
                if result.returncode:raise ValueError('SEALED_ENTRY_BRIDGE_BUILD_FAILED')
                bridge.chmod(0o555);(out/bridge.name).write_bytes(bridge.read_bytes());bridges[label]=hashlib.sha256(bridge.read_bytes()).hexdigest()
            wrong_size=fixture/'I_Mortal-node-wrong-size.so';wrong_size.write_bytes(b'public-wrong-size');wrong_size.chmod(0o444)
            altered=bytearray((extracted/'roots/node/lib/x86_64-linux-gnu/libnode.so.127').read_bytes());altered[-1]^=1
            wrong_digest=fixture/'I_Mortal-node-wrong-digest.so';wrong_digest.write_bytes(altered);wrong_digest.chmod(0o444);del altered
            expected=['/'+name.removeprefix('roots/node/')for name in manifest['files']if name.startswith('roots/node/')]+['/test/I_Mortal-analysis-node']
            text=probe_module.PROBE.replace('EXPECTED_IMAGE_FILES',json.dumps(expected)).replace("mode:kernel?'kernel-readonly':'restricted',checks","uid:process.getuid(),mode:kernel?'kernel-readonly':'restricted',checks")
            original="check(Object.keys(os.networkInterfaces()).every(name=>name==='lo'));"
            if text.count(original)!=1:raise ValueError('EXACT_PROBE_CONTRACT_REQUIRED')
            text=text.replace(original,"let denied=false;try{os.networkInterfaces();}catch(error){denied=error.code==='ERR_SYSTEM_ERROR'&&error.info?.errno===1;}check(denied);")
            text=text.replace('console.log(JSON.stringify({',"const sealedEntry=fs.readFileSync('/proc/self/maps','utf8').includes('/memfd:I_Mortal-analysis-node');check(sealedEntry);\nconsole.log(JSON.stringify({sealed_entry:sealedEntry,")
            text=text.replace('console.log(JSON.stringify({',"const sealedNodeLibrary=fs.readFileSync('/proc/self/maps','utf8').includes('/memfd:I_Mortal-node-library');check(sealedNodeLibrary);\nconsole.log(JSON.stringify({sealed_node_library:sealedNodeLibrary,")
            text+="\nawait new Promise(resolve=>setTimeout(resolve,120000));\n"
            (fixture/'probe.mjs').write_text(text);(fixture/'probe.mjs').chmod(0o444)
            flags=namespace.node_flags()+['--allow-fs-read=/proc/self/status','--allow-fs-read=/proc/self/maps','--allow-fs-read=/proc/self/fd/0','--allow-fs-read=/dev/null']
            prefix=namespace.command(extracted/'roots/node',fixture,namespace.stage_reviewed_sandbox(extracted/'roots/node',fixture))
            argv=prefix+['/test/I_Mortal-entry-sealed']+flags[1:]+['/test/probe.mjs','restricted']
            os.chown(base,uid,gid)
            # These fixed negative cases must exit before producing any JS result.
            for label,arguments,expected_exit in [
                ('filter-install-denied',prefix+['/test/I_Mortal-analysis-install-denied']+flags[1:]+['/test/probe.mjs','restricted'],126),
                ('missing-fixed-options',prefix+['/test/I_Mortal-analysis-node'],125),
                ('extra-eval-option',argv+['--eval=throw Error("I_Mortal_unapproved")'],125),
                ('unsealed-executable',prefix+['/test/I_Mortal-analysis-node']+flags[1:]+['/test/probe.mjs','restricted'],122),
                ('wrong-entry-digest',prefix+['/test/I_Mortal-entry-wrong-digest']+flags[1:]+['/test/probe.mjs','restricted'],121),
                ('sealed-copy-tamper',prefix+['/test/I_Mortal-entry-copy-tamper']+flags[1:]+['/test/probe.mjs','restricted'],121)]:
                unit,process=start(arguments);stdout,stderr=process.communicate(timeout=15)
                (out/(label+'.log')).write_bytes(stdout+stderr)
                if process.returncode!=expected_exit or stdout:raise ValueError('DIRECT_ENTRY_NOT_FAIL_CLOSED:'+label)
                if label=='sealed-copy-tamper'and stderr!=b'I_Mortal_sealed_copy_rejected\n':raise ValueError('SEALED_COPY_GATE_REJECTION_NOT_OBSERVED')
                records.append(dict(unit=unit,case=label,expected_exit=expected_exit,actual_exit=process.returncode,javascript_result_produced=False))
            for label,source in [('library-wrong-size',wrong_size),('library-wrong-digest',wrong_digest)]:
                # Operator-only dependency replacement in a fresh namespace;
                # source image and normal namespace policy are not modified.
                fault_prefix=prefix[:-1]+['--ro-bind',str(source),'/lib/x86_64-linux-gnu/libnode.so.127','--']
                unit,process=start(fault_prefix+['/test/I_Mortal-entry-sealed']+flags[1:]+['/test/probe.mjs','restricted'])
                stdout,stderr=process.communicate(timeout=15);(out/(label+'.log')).write_bytes(stdout+stderr)
                if process.returncode!=127 or stdout:raise ValueError('LIBRARY_ADMISSION_NOT_CLOSED:'+label)
                records.append(dict(unit=unit,case=label,actual_exit=127,javascript_result_produced=False,test_only_library_mount_override=True))
            pristine=entry.read_bytes()
            try:
                entry.unlink();entry.write_bytes(wrong_symbol.read_bytes());entry.chmod(0o555)
                unit,process=start(prefix+['/test/I_Mortal-entry-wrong-symbol']+flags[1:]+['/test/probe.mjs','restricted'])
                stdout,stderr=process.communicate(timeout=15);(out/'wrong-symbol.log').write_bytes(stdout+stderr)
                if process.returncode!=127 or stdout or stderr!=b'I_Mortal_symbol_provenance_rejected\n':raise ValueError('SYMBOL_PROVENANCE_REJECTION_NOT_OBSERVED')
                records.append(dict(unit=unit,case='dependency-symbol-substitution',actual_exit=127,dependency_symbol_found=True,wrong_symbol_not_called=True,javascript_result_produced=False))
            finally:
                entry.unlink();entry.write_bytes(pristine);entry.chmod(0o555)
            pristine=entry.read_bytes()
            try:
                entry.unlink();entry.write_bytes(wrong_offset.read_bytes());entry.chmod(0o555)
                unit,process=start(prefix+['/test/I_Mortal-entry-wrong-offset']+flags[1:]+['/test/probe.mjs','restricted'])
                stdout,stderr=process.communicate(timeout=15);(out/'wrong-offset.log').write_bytes(stdout+stderr)
                if process.returncode!=127 or stdout or stderr!=b'I_Mortal_symbol_offset_rejected\n':raise ValueError('SYMBOL_OFFSET_REJECTION_NOT_OBSERVED')
                records.append(dict(unit=unit,case='same-inode-wrong-executable-offset',actual_exit=127,same_sealed_inode_remapped=True,wrong_function_not_called=True,javascript_result_produced=False))
            finally:
                entry.unlink();entry.write_bytes(pristine);entry.chmod(0o555)
            # Every mutation is a synthetic operator fixture inside this private
            # temporary directory; the immutable source image is not modified.
            for label,target in second_stage_entries.items():
                pristine=entry.read_bytes()
                try:
                    entry.unlink();entry.write_bytes(target.read_bytes());entry.chmod(0o555)
                    unit,process=start(prefix+['/test/I_Mortal-entry-'+label]+flags[1:]+['/test/probe.mjs','restricted'])
                    stdout,stderr=process.communicate(timeout=15)
                    (out/('second-stage-'+label+'.log')).write_bytes(stdout+stderr)
                    expected=('I_Mortal_second_stage_'+label+'\n').encode()
                    if process.returncode!=129 or stdout or stderr!=expected:raise ValueError('SECOND_STAGE_FAIL_CLOSED_NOT_OBSERVED:'+label)
                    records.append(dict(unit=unit,case='second-stage-'+label,actual_exit=129,javascript_result_produced=False,test_marker_observed=True))
                finally:
                    entry.unlink();entry.write_bytes(pristine);entry.chmod(0o555)
            for candidate_case in ('missing','fifo','directory','symlink','writable','empty','oversized','hardlink','tampered'):
                entry.unlink();alias=fixture/'I_Mortal-public-entry-alias'
                try:
                    if candidate_case=='fifo':os.mkfifo(entry,0o444)
                    elif candidate_case=='directory':entry.mkdir()
                    elif candidate_case=='symlink':entry.symlink_to('/I_Mortal-synthetic-unapproved')
                    elif candidate_case!='missing':
                        data=b''if candidate_case=='empty'else b'0'*(1024*1024+1)if candidate_case=='oversized'else pristine[:-1]+bytes([pristine[-1]^1])if candidate_case=='tampered'else pristine
                        entry.write_bytes(data);entry.chmod(0o644 if candidate_case=='writable'else 0o555)
                        if candidate_case=='hardlink':os.link(entry,alias)
                    started=time.monotonic();unit,process=start(argv)
                    stdout,stderr=process.communicate(timeout=8)
                    elapsed=time.monotonic()-started
                    (out/('candidate-'+candidate_case+'.log')).write_bytes(stdout+stderr)
                    if process.returncode!=121 or stdout:raise ValueError('CANDIDATE_NOT_REJECTED:'+candidate_case)
                    records.append(dict(unit=unit,case='candidate-'+candidate_case,actual_exit=121,javascript_result_produced=False,elapsed_seconds=elapsed))
                finally:
                    if entry.is_dir()and not entry.is_symlink():entry.rmdir()
                    elif entry.exists()or entry.is_symlink():entry.unlink()
                    if alias.exists():alias.unlink()
                    entry.write_bytes(pristine);entry.chmod(0o555)
            for mode in ('cancel','deadline'):
                unit,process=start(argv);payload=line(process);info=observe(unit)
                (out/('node-'+mode+'.probe.json')).write_text(json.dumps(payload,indent=2)+'\n')
                if (payload.get('uid')!=uid or payload.get('checks')!=31 or payload.get('actual_packaged_conversation_completed')is not True
                        or payload.get('networkError')!='EPERM' or payload.get('sealed_entry')is not True or payload.get('sealed_node_library')is not True or any(p.endswith('.so')and p.startswith('/test/')for p in payload.get('mapped_files',[]))):
                    raise ValueError('COMBINED_PACKAGED_WORKER_FAILED')
                pids=[int(p)for p in Path('/sys/fs/cgroup'+info['ControlGroup'],'cgroup.procs').read_text().split()];handles=open_pids(info['ControlGroup'],pids)
                started=time.monotonic()
                try:
                    if mode=='cancel':stop(unit)
                    tail=finish(process,unit,'node-'+mode,timeout=75 if mode=='deadline'else 10)
                    exited(handles)
                    elapsed=time.monotonic()-started
                    if mode=='deadline'and(tail.get('Result')!='timeout' or not 40<elapsed<75):raise ValueError('ACTUAL_DEADLINE_RETIREMENT_REQUIRED')
                finally:
                    for fd in handles:os.close(fd)
                group=Path('/sys/fs/cgroup'+info['ControlGroup'])
                if group.exists()and 'populated 1'in(group/'cgroup.events').read_text():raise ValueError('COMBINED_GROUP_NOT_EMPTY')
                builder.tree(extracted,manifest['files'],manifest['empty_directories'])
                records.append(dict(unit=unit,case='combined-node-'+mode,probe=payload,actual_policy=info,pidfd_all_exited=True,cgroup_empty=True,result=tail.get('Result'),retirement_elapsed_seconds=elapsed))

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
    report=dict(title='I_Mortal early execution-settings lock experiment',early_mdwe_enabled=True,personality_change_denied_by_initial_filter=True,second_stage_failure_cases=5,single_main_thread_snapshot_required=True,postload_memory_experiment=True,postload_native_denial_checks_per_normal_worker=12,adversarial_control_variants_have_postload_policy=False,prototype_promoted=False,scope='local privileged operator with non-root disposable workers; not production acceptance',
                source_sha256=pins,worker_uid=uid,operator_root_used=True,operator_python_version=sys.version.split()[0],limits=dict(policy.LIMITS),cases=records,
                image_sha256=plan['image_sha256'],manifest_sha256=plan['manifest_sha256'],packaged_node_checks=62,sealed_node_library_verified=True,symbol_bound_to_sealed_node_object=True,symbol_export_and_file_offset_bound=True,node_library_pin=node_meta,transitive_libraries_sealed=False,bootstrap_crypto_and_loader_admitted=False,pinned_executable_sha256=entry_digest.hex(),bridge_sha256=bridges,sealed_executable_delivery_verified=True,sealed_destination_readback_verified=True,local_digest_is_independent_approval=False,guard_source_sha256=hashlib.sha256((out/'diagnostic-initial-filter.c').read_bytes()).hexdigest(),baseline_guard_source_sha256=pins['components/analysis-worker-containment/analysis_syscalls.c'],combined_namespace_filter_resource_cases=2,actual_runtime_deadline_verified=True,
                fd_exhaustion_denial=True,pid_exhaustion_denial=True,cpu_throttling_observed=True,cgroup_oom_observed=True,
                detached_descendant_retired=True,whole_group_exit_pidfd_verified=True,
                production_host_template_compatibility_accepted=False,os_process_syscall_confinement_accepted=False,combined_local_diagnostic_passed=True,linked_guard_before_javascript=True,preload_used=False,native_entrypoint_not_production_admission=True,
                native_admission_accepted=False,independent_approval=False,platform_device_acceptance={p:False for p in ('windows','linux','android','ios','macos')},
                browser_accepted=False,full_identifier_obfuscation=False,production_ready=False,credential_enrollment_enabled=False,live_signing_enabled=False,
                cloud_resources_modified=False,production_keys_accessed=False,protected_trading_model_modified=False)
    with(out/'review.json').open('x',encoding='utf-8')as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print('I_Mortal sealed executable/filter/resource/lifecycle diagnostics passed; production DENY.')


if __name__=='__main__':main()
