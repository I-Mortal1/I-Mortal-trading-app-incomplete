"""I_Mortal operator-only packaged analysis containment diagnostic, no deployment."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PLAN = 'deployment/production-completion/I_Mortal-replay-build-input.pending.json'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


PROBE = r"""import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {createBankrConversation} from '/opt/imortal-receiver/components/local-trading-agent/src/bankr-conversation.mjs';
const kernel=process.argv[2]==='kernel',denials={};let checks=0;
const check=value=>{if(!value)throw Error('I_Mortal_ANALYSIS_PROBE_FAILED:'+checks);checks++;};
check(Object.keys(process.env).every(name=>['PATH','LANG','PWD','SSL_CERT_FILE','SSL_CERT_DIR','OPENSSL_CONF'].includes(name)));
check(!Object.hasOwn(process.env,'IMORTAL_OPERATOR_FIXTURE_CANARY')&&!Object.hasOwn(process.env,'HOME'));
check(fs.readlinkSync('/proc/self/fd/0')==='/dev/null');
for(const path of ['/home','/root','/mnt','/etc/shadow','/bin/sh','/bin/bash','/usr/bin/curl']){
 let absent=false;try{absent=!fs.existsSync(path);}catch(error){absent=error.code==='ERR_ACCESS_DENIED';}check(absent);
}
const status=fs.readFileSync('/proc/self/status','utf8');
check(/^CapEff:\s+0+$/m.test(status)&&/^NoNewPrivs:\s+1$/m.test(status));
check(Object.keys(os.networkInterfaces()).every(name=>name==='lo'));
const expected=new Set(EXPECTED_IMAGE_FILES);
const mapped=fs.readFileSync('/proc/self/maps','utf8').split('\n').map(line=>line.match(/\s(\/[^ ]+)(?: \(deleted\))?$/)?.[1]).filter(path=>path&&!path.startsWith('/memfd:'));
check(mapped.length>0&&mapped.every(path=>expected.has(path)));
for(const path of ['/tmp/probe-file','/state/probe-file','/dev/probe-file','/test/probe-file','/etc/probe-file','/opt/imortal-receiver/probe-file','/proc/self/oom_score_adj']){
 let code;try{fs.writeFileSync(path,'0');}catch(error){code=error.code;}
 check(kernel?['EROFS','EACCES','EPERM'].includes(code):code==='ERR_ACCESS_DENIED');denials[path]=code;
}
let spawnDenied=false;try{spawnDenied=spawnSync('/usr/bin/node',['--version']).error?.code==='ERR_ACCESS_DENIED';}catch(error){spawnDenied=error.code==='ERR_ACCESS_DENIED';}check(spawnDenied);
let codeDenied=false;try{Function('return 1')();}catch(error){codeDenied=error instanceof EvalError;}check(codeDenied);
let addonDenied=false;try{process.dlopen({exports:{}},'/not-present.node');}catch(error){addonDenied=['ERR_DLOPEN_DISABLED','ERR_ACCESS_DENIED'].includes(error.code);}check(addonDenied);
const networkError=await new Promise(resolve=>{const socket=new net.Socket();const timer=setTimeout(()=>{socket.destroy();resolve('NOT_DENIED');},1000);socket.once('error',error=>{clearTimeout(timer);socket.destroy();resolve(error.code);});socket.connect(443,'203.0.113.1');});
check(['ENETUNREACH','EHOSTUNREACH','ENETDOWN','EPERM','EACCES','ERR_ACCESS_DENIED'].includes(networkError));
let inspections=0,completions=0;
const caller=Object.freeze({accountId:'fixture',sessionId:'fixture'});
const chat=createBankrConversation({model:'fixture',inspectConnection:async wire=>{inspections++;const packet=JSON.parse(wire);return {protocol:packet.protocol,packetDigest:createHash('sha256').update(wire).digest('hex'),accepted:true,expiresAt:Date.now()+10000};},completeModel:async actual=>{check(actual===caller);completions++;return {choices:[{message:{role:'assistant',content:'Available'}}]};}});
const result=await chat.respond(caller,'Status',{read(){throw Error('Unexpected read');}});
check(result.reply==='Available'&&result.hasExecutionAuthority===false&&inspections===2&&completions===1);
const inspect=async wire=>({protocol:JSON.parse(wire).protocol,packetDigest:createHash('sha256').update(wire).digest('hex'),accepted:true,expiresAt:Date.now()+10000});
const mutable={accountId:'fixture',sessionId:'fixture'};let forbiddenCompletions=0,identityDenied=false;
const moved=createBankrConversation({model:'fixture',inspectConnection:async wire=>{mutable.accountId='other';return inspect(wire);},completeModel:async()=>{forbiddenCompletions++;return {};}});
try{await moved.respond(mutable,'Status',{read(){throw Error('Unexpected read');}});}catch(error){identityDenied=error.message==='AUTHENTICATED_NATIVE_SESSION_REQUIRED';}
check(identityDenied&&forbiddenCompletions===0);
const original={choices:[{message:{role:'assistant',content:'Inspected'}}]};
const snap=createBankrConversation({model:'fixture',inspectConnection:async wire=>{if(JSON.parse(wire).surface==='model')original.choices[0].message.content='Uninspected';return inspect(wire);},completeModel:async()=>original});
check((await snap.respond(caller,'Status',{read(){throw Error('Unexpected read');}})).reply==='Inspected');
let reads=0,injectionDenied=false;
const injected=createBankrConversation({model:'fixture',inspectConnection:inspect,completeModel:async()=>({choices:[{message:{role:'assistant',content:null,tool_calls:[{type:'function',id:'one',function:{name:'read_file',arguments:'{"path":".env"}'}}]}}]})});
try{await injected.respond(caller,'Status',{read(){reads++;return {};}});}catch(error){injectionDenied=error.message==='CHAT_PLAN_INVALID';}
check(injectionDenied&&reads===0);
console.log(JSON.stringify({mode:kernel?'kernel-readonly':'restricted',checks,denials,networkError,version:process.version,mapped_files:[...new Set(mapped)].sort(),actual_packaged_conversation_completed:true,stdin_is_null:true,caller_and_reply_mutation_denied:true,injected_file_tool_denied:true}));
"""


def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    output = parser.parse_args().output.absolute()
    if os.name != 'posix' or os.geteuid() == 0:
        raise ValueError('NONROOT_LINUX_DIAGNOSTIC_REQUIRED')
    if output.exists() or output.parent.resolve() != output.parent or not output.is_relative_to(ROOT/'artifacts'):
        raise ValueError('FRESH_CANONICAL_ARTIFACT_REQUIRED')
    builder = load('analysis_image_reader', ROOT/'tools/release-hardening/assemble_receiver_roots.py')
    policy = load('analysis_namespace_policy', ROOT/'components/analysis-worker-containment/namespace_policy.py')
    policy.reviewed_sandbox_digest()  # fixed public dependency preflight before native work
    pins = {}

    def read(name, expected=None):
        # Evidence includes reviewed public tests; image-entry validation excludes
        # them, so keep a separate bounded public-evidence path policy here.
        if not isinstance(name,str) or not name or len(name)>2048 or '\\' in name or ':' in name or any(ord(c)<32 for c in name):
            raise ValueError('RELATIVE_PUBLIC_EVIDENCE_REQUIRED')
        path = PurePosixPath(name)
        if (path.is_absolute() or str(path)!=name or '..' in path.parts
                or path.parts[0] not in ('artifacts','components','tools','scripts','deployment')
                or any(part.lower() in ('.git','credentials','secrets','private-review','protected security','node_modules') or part.lower().startswith('.env') or part.lower().endswith(('.key','.p12','.pfx')) for part in path.parts)
                or (ROOT/name).resolve() != ROOT/name):
            raise ValueError('RELATIVE_PUBLIC_EVIDENCE_REQUIRED')
        raw = builder.read(ROOT/name); digest = hashlib.sha256(raw).hexdigest()
        if expected is not None and digest != expected: raise ValueError('INPUT_HASH_MISMATCH')
        if name in pins and pins[name] != digest: raise ValueError('INPUT_CHANGED')
        pins[name] = digest
        return raw

    plan = json.loads(read(PLAN))
    if any(plan.get(name) is not False for name in ('production_ready','live_signing_enabled','credential_enrollment_enabled')):
        raise ValueError('UNAPPROVED_CANDIDATE_ONLY')
    for name in ('candidate','manifest'):
        if not plan[name].startswith('artifacts/'): raise ValueError('WORKSPACE_IMAGE_REQUIRED')
    image = read(plan['candidate'], plan['image_sha256'])
    manifest = json.loads(read(plan['manifest'], plan['manifest_sha256']))
    if len(manifest['files']) != 1157: raise ValueError('EXACT_IMAGE_INVENTORY_REQUIRED')
    for name, expected in manifest['input_sha256'].items(): read(name, expected)
    for path in (Path(__file__), Path(builder.__file__), Path(policy.__file__), ROOT/'components/analysis-worker-containment/test_namespace_policy.py'):
        read(path.relative_to(ROOT).as_posix())
    output.mkdir(mode=0o700)
    env = {'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':'/synthetic-operator-home','IMORTAL_OPERATOR_FIXTURE_CANARY':'synthetic-only'}
    results = []
    with tempfile.TemporaryDirectory(prefix='I_Mortal-analysis-') as temporary:
        base = Path(temporary); base.chmod(0o700)
        snapshot = base/'image.squashfs'; snapshot.write_bytes(image)
        extracted = base/'image'
        subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(extracted),str(snapshot)],env=env,stdin=subprocess.DEVNULL,close_fds=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=120)
        builder.tree(extracted,manifest['files'],manifest['empty_directories'])
        fixture = base/'fixture'; fixture.mkdir()
        expected = ['/'+name.removeprefix('roots/node/') for name in manifest['files'] if name.startswith('roots/node/')]
        probe = fixture/'probe.mjs'; probe.write_text(PROBE.replace('EXPECTED_IMAGE_FILES',json.dumps(expected))); probe.chmod(0o444)
        for mode in ('restricted','kernel'):
            flags = policy.node_flags()+['--allow-fs-read=/proc/self/status','--allow-fs-read=/proc/self/maps','--allow-fs-read=/proc/self/fd/0','--allow-fs-read=/dev/null']
            if mode == 'kernel': flags += ['--allow-fs-read=/','--allow-fs-write=/']
            args = policy.command(extracted/'roots/node',fixture,policy.stage_reviewed_sandbox(extracted/'roots/node',fixture))+flags+['/test/probe.mjs',mode]
            result = subprocess.run(args,env=env,stdin=subprocess.DEVNULL,close_fds=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=45)
            (output/(mode+'.log')).write_text('CHILD_EXIT_NONZERO' if result.returncode else 'CHILD_EXIT_ZERO', encoding='utf-8')
            if result.returncode or len(result.stdout) > 65536: raise ValueError('ANALYSIS_NAMESPACE_PROBE_FAILED:'+mode)
            parsed = json.loads(result.stdout)
            if not parsed['actual_packaged_conversation_completed']: raise ValueError('PACKAGED_HARNESS_NOT_EXECUTED')
            results.append(parsed)
        builder.tree(extracted,manifest['files'],manifest['empty_directories'])
    for name, expected in pins.items(): builder.pinned(ROOT/name,expected)
    report = dict(title='I_Mortal read-only analysis worker containment diagnostic',
                  scope='nonroot Linux namespace and Node permission software candidate only',
                  image=plan['candidate'],image_sha256=plan['image_sha256'],manifest_sha256=plan['manifest_sha256'],
                  image_files_verified=1157,source_sha256=pins,probes=results,
                  host_home_project_or_libraries_mounted=False,inherited_environment_cleared=True,
                  standard_input_null_verified=True,operator_close_fds_requested=True,
                  public_network_available=False,writable_state_mount_present=False,
                  kernel_readonly_denials_checked_with_test_only_node_write_grants=True,
                  test_only_fixture_mount_and_proc_read_grants=True,
                  application_runtime_bytes_changed=False,production_launcher_installed=False,
                  os_process_syscall_seccomp_denial_accepted=False,cgroup_and_group_retirement_accepted=False,
                  independent_runtime_approval=False,native_admission_accepted=False,
                  platform_acceptance={name:False for name in ('windows','linux','android','ios','macos')},
                  browser_accepted=False,full_identifier_obfuscation=False,production_ready=False,
                  credential_enrollment_enabled=False,live_signing_enabled=False,
                  production_keys_accessed=False,cloud_resources_modified=False,protected_trading_model_modified=False)
    with (output/'review.json').open('x',encoding='utf-8') as stream: json.dump(report,stream,indent=2); stream.write('\n')
    print('I_Mortal packaged analysis containment diagnostic passed; production acceptance pending.')


if __name__ == '__main__': main()
