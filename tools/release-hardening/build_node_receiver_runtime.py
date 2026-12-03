"""Offline Linux Node/component user-space image; never deploys or enrolls trust.

Only explicit public Node/ELF paths are read. DT_NEEDED coverage is not coverage
of dlopen, TLS/NSS resources, the kernel, bootstrap, provenance or licenses.
"""
import argparse,hashlib,importlib.util,json,os,re,stat,subprocess,tempfile
from pathlib import Path,PurePosixPath
spec=importlib.util.spec_from_file_location('receiver_elf',Path(__file__).with_name('elf_closure.py'))
elf=importlib.util.module_from_spec(spec);spec.loader.exec_module(elf)
profile_spec=importlib.util.spec_from_file_location('node_network_profile',Path(__file__).with_name('node_network_profile.py'))
profile=importlib.util.module_from_spec(profile_spec);profile_spec.loader.exec_module(profile)
ROOT=Path(__file__).resolve().parents[2]
NODE_RUNPATH='$ORIGIN/../lib:$ORIGIN/'
# The strict namespace profile always binds the image's own /etc. An empty
# directory is required even when DNS/TLS resources are intentionally omitted.
EMPTY_DIRS=('proc','dev','tmp','state','test','etc')
MANIFEST_MAX_BYTES = 1024 * 1024

def public_library_path(path):
    p=PurePosixPath(path.as_posix())
    if not p.is_absolute() or '..' in p.parts or not any(p.is_relative_to(PurePosixPath(root)) for root in ('/lib','/lib64','/usr/lib','/usr/lib64')):raise ValueError('PUBLIC_NODE_SDK_LIBRARY_REQUIRED')
    return path

def parse_metadata(text,*,node=False):
    if ('Class:                             ELF64' not in text or 'Advanced Micro Devices X86-64' not in text):raise ValueError('NODE_ELF_PLATFORM_REQUIRED')
    if '(RPATH)' in text:raise ValueError('NODE_RPATH_FORBIDDEN')
    paths=re.findall(r'\(RUNPATH\).*?\[([^\]]*)\]',text)
    if paths and (not node or paths!=[NODE_RUNPATH]):raise ValueError('NODE_RUNPATH_REVIEW_REQUIRED')
    needed=[elf.library_name(v) for v in re.findall(r'\(NEEDED\).*?\[([^\]]+)\]',text)]
    interpreters=re.findall(r'Requesting program interpreter: ([^\]]+)\]',text)
    if interpreters and interpreters!=['/lib64/ld-linux-x86-64.so.2']:raise ValueError('NODE_INTERPRETER_REVIEW_REQUIRED')
    sonames=re.findall(r'\(SONAME\).*?\[([^\]]+)\]',text)
    if len(sonames)>1:raise ValueError('AMBIGUOUS_NODE_SONAME')
    return dict(needed=needed,interpreter=interpreters[0] if interpreters else None,soname=elf.library_name(sonames[0]) if sonames else None,runpath=paths)

def metadata(path,*,node=False):
    result=subprocess.run(['/usr/bin/readelf','-h','-l','-d',str(path)],capture_output=True,timeout=15,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    if result.returncode or len(result.stdout)>256*1024:raise ValueError('NODE_ELF_METADATA_UNAVAILABLE')
    return parse_metadata(result.stdout.decode('ascii'),node=node)

def tree(root,files):
    # I_Mortal: rglob validates descendants, not the image root itself.
    root_info=root.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or stat.S_IMODE(root_info.st_mode)!=0o555:
        raise ValueError('NODE_RUNTIME_ROOT_MODE_MISMATCH')
    actual=set();directories=set();expected=set(EMPTY_DIRS)
    if 'etc/imortal/ca-bundle.pem' in files:expected.add('etc/imortal/empty-certs');expected.update(('etc','etc/imortal'))
    for name in files:
        expected.update(str(p) for p in Path(name).parents if str(p)!='.')
    for p in root.rglob('*'):
        info=p.lstat()
        if stat.S_ISDIR(info.st_mode):
            name=p.relative_to(root).as_posix();directories.add(name)
            if stat.S_IMODE(info.st_mode)!=0o555:raise ValueError('NODE_RUNTIME_DIRECTORY_MODE_MISMATCH')
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError('NODE_RUNTIME_LINK_OR_SPECIAL_FILE')
        name=p.relative_to(root).as_posix();actual.add(name)
        if name not in files or elf.sha(elf.read(p))!=files[name]['sha256'] or stat.S_IMODE(info.st_mode)!=files[name]['mode']:raise ValueError('NODE_RUNTIME_READBACK_MISMATCH')
    if actual!=set(files) or directories!=expected:raise ValueError('NODE_RUNTIME_TREE_MISMATCH')

def decode_manifest(raw):
    if len(raw) > MANIFEST_MAX_BYTES:
        raise ValueError('COMPONENT_MANIFEST_TOO_LARGE')

    def unique_fields(pairs):
        fields = {}
        for name, value in pairs:
            if name in fields:
                raise ValueError('DUPLICATE_MANIFEST_FIELD')
            fields[name] = value
        return fields

    def reject_constant(_):
        raise ValueError('INVALID_MANIFEST_NUMBER')

    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields,
                      parse_constant=reject_constant)


def validate_component_profile(m,*,require_current=True):
    # Legacy metadata inspection must be explicit; the builder always uses current.
    if type(require_current) is not bool:raise ValueError('EXACT_CURRENT_PROFILE_MODE_REQUIRED')
    if type(m) is not dict:raise ValueError('EXACT_LINUX_COMPONENT_PROFILE_REQUIRED')
    channel=m.get('protocol')=='imortal-model-receiver-component-v2'
    fields={'protocol','target','entry','exports','files','sources','builtins','tools','node_runtime_packaged','operating_system_packaged','release_approved','production_ready','live_signing_enabled','loaded_code_attestation_established','all_five_platforms_accepted'}
    flags=fields-{'protocol','target','entry','exports','files','sources','builtins','tools'}
    sources={'components/local-trading-agent/src/'+n for n in ['bankr-access.mjs','bankr-conversation.mjs','bankr-model-broker.mjs','bip39-english-public.json','llm-auth-boundary.mjs','model-completion-ledger.mjs','model-completion-receiver.mjs','model-content-inspection.mjs','model-tool-results.mjs','public-native-reply.mjs','recognized-secret-text.mjs','windows-private-store.mjs']}
    sources.update('components/account-authentication-host/wwwroot/'+n for n in ['bankr-chat-intents.mjs','exchange-catalog.json','trade-expiry.mjs'])
    if require_current:
        sources.difference_update('components/local-trading-agent/src/'+n for n in
                                  ['bankr-conversation.mjs','model-content-inspection.mjs','model-tool-results.mjs'])
        sources.remove('components/account-authentication-host/wwwroot/exchange-catalog.json')
        sources.update('components/local-trading-agent/src/'+n for n in ['I_Mortal-bounded-response.mjs','I_Mortal-model-tool-definitions.mjs','model-tool-history.mjs','private-store-parent-preflight.mjs','private-store-ancestor-policy.mjs'])
        sources.update('components/account-authentication-host/wwwroot/'+n for n in ['trading-reply-envelope.mjs','trading-result-policy.mjs','trading-public-errors.mjs','exchange-connection-routes.mjs','agent-trade-performance.mjs'])
    if channel:sources.add('components/local-trading-agent/src/model-receiver-channel.mjs')
    exports=['ModelCompletionLedger','createBankrModelBroker','createModelCompletionReceiver']+(['serveModelReceiverChannel'] if channel else [])
    builtins=sorted(['node:crypto','node:fs','node:module','node:path','node:sqlite','node:url','node:util']+(['node:perf_hooks'] if require_current else [])+(['node:events','node:stream'] if channel else []))
    if (set(m)!=fields or m.get('protocol') not in ('imortal-model-receiver-component-v1','imortal-model-receiver-component-v2') or m.get('target')!='linux' or m.get('entry')!='service.mjs' or m.get('exports')!=exports or m.get('builtins')!=builtins or m.get('tools')!={'acorn':'8.15.0','obfuscator':'5.9.0'} or any(m.get(k) is not False for k in flags)):
        raise ValueError('EXACT_LINUX_COMPONENT_PROFILE_REQUIRED')
    if type(m.get('sources')) is not dict or set(m['sources'])!=sources or any(type(v) is not str or not re.fullmatch('[a-f0-9]{64}',v) for v in m['sources'].values()) or type(m.get('files')) is not dict or set(m['files'])!=sources|{'service.mjs','package.json'}:
        raise ValueError('EXACT_COMPONENT_CLOSURE_REQUIRED')
    for item in m['files'].values():
        if (type(item) is not dict or set(item) != {'sha256', 'size'}
                or type(item['sha256']) is not str or not re.fullmatch('[a-f0-9]{64}', item['sha256'])
                or type(item['size']) is not int or not 0 <= item['size'] <= 8 * 1024 * 1024):
            raise ValueError('SAFE_COMPONENT_INVENTORY_REQUIRED')
    return channel

def validate_network_config_content(resource_root):
    # Hash-consistent manifests alone must not authorize changed DNS/TLS policy.
    configs={name:elf.read(resource_root/name) for name in profile.CONFIGS}
    return profile.validate_configs(configs)

def build(*,node,node_sha,component,component_manifest,component_pin,output,network_resources=None,network_pin=None):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if os.name!='posix':raise ValueError('LINUX_NODE_IMAGE_BUILD_REQUIRED')
    for p in (node,component,component_manifest,output):
        if not p.is_absolute() or p.resolve()!=p:raise ValueError('CANONICAL_NODE_RUNTIME_PATH_REQUIRED')
    if not output.is_relative_to(ROOT/'artifacts') or output.exists() or not output.parent.is_dir():raise ValueError('FRESH_NODE_RUNTIME_OUTPUT_REQUIRED')
    node_raw=elf.read(node)
    if elf.sha(node_raw)!=node_sha:raise ValueError('NODE_EXECUTABLE_PIN_MISMATCH')
    raw=elf.read(component_manifest,max_bytes=MANIFEST_MAX_BYTES)
    if elf.sha(raw)!=component_pin:raise ValueError('NODE_COMPONENT_PIN_MISMATCH')
    m=decode_manifest(raw)
    validate_component_profile(m)
    elf.inventory(component,m)
    sources={node:node_sha};queue=[(node,True)];details={};libraries={};sdk=Path('/')
    while queue:
        path,is_node=queue.pop(0)
        if path in details:continue
        row=metadata(path,node=is_node);details[path]=row
        wanted=list(row['needed'])+(['ld-linux-x86-64.so.2'] if row['interpreter'] else [])
        for name in wanted:
            if name in libraries:continue
            candidates=[]
            for virtual in (['/lib64/ld-linux-x86-64.so.2'] if name=='ld-linux-x86-64.so.2' else [d+'/'+name for d in ('/lib/x86_64-linux-gnu','/usr/lib/x86_64-linux-gnu')]):
                try:p=elf.sdk_file(sdk,virtual)
                except FileNotFoundError:continue
                public_library_path(p);data=elf.read(p)
                if data[:4]!=b'\x7fELF':raise ValueError('NODE_LIBRARY_NOT_ELF')
                candidates.append((p,elf.sha(data)))
            if not candidates or len({pin for _,pin in candidates})!=1:raise ValueError('NODE_LIBRARY_MISSING_OR_AMBIGUOUS:'+name)
            p,pin=candidates[0];libraries[name]=p;sources[p]=pin;queue.append((p,False))
        if len(details)>128:raise ValueError('NODE_LIBRARY_COUNT_LIMIT')
    entries={'usr/bin/node':(node,node_sha,0o555)}
    for name,p in sorted(libraries.items()):entries[('lib64/' if name=='ld-linux-x86-64.so.2' else 'lib/x86_64-linux-gnu/')+name]=(p,sources[p],0o555)
    resource_names=set()
    for p in details:
        if p==node or p.name.startswith('libnode.so.'):
            resource_names.update(v.decode('ascii') for v in re.findall(rb'/usr/share/nodejs/[A-Za-z0-9_./-]+\.js',elf.read(p)))
    if not 1<=len(resource_names)<=16:raise ValueError('BOUNDED_NODE_EXTERNAL_RESOURCE_REVIEW_REQUIRED')
    for virtual in sorted(resource_names):
        if '..' in Path(virtual).parts:raise ValueError('UNSAFE_NODE_RESOURCE_PATH')
        p=elf.sdk_file(sdk,virtual)
        if not p.is_relative_to(Path('/usr/share/nodejs').resolve()):raise ValueError('NODE_RESOURCE_NAMESPACE_ESCAPE')
        pin=elf.sha(elf.read(p));sources[p]=pin;entries[virtual.lstrip('/')]=(p,pin,0o444)
    for name,item in m['files'].items():entries['opt/imortal-receiver/'+elf.relative(name)]=(component/name,item['sha256'],0o444)
    network_raw=None
    if (network_resources is None)!=(network_pin is None):raise ValueError('PINNED_NETWORK_RESOURCES_REQUIRED')
    if network_resources is not None:
        if not network_resources.is_absolute() or network_resources.resolve()!=network_resources:raise ValueError('CANONICAL_NETWORK_RESOURCES_REQUIRED')
        network_raw=elf.read(network_resources/'network-resources.json',max_bytes=MANIFEST_MAX_BYTES)
        if elf.sha(network_raw)!=network_pin:raise ValueError('NETWORK_RESOURCE_PIN_MISMATCH')
        network=decode_manifest(network_raw)
        allowed={'etc/hosts','etc/nsswitch.conf','etc/resolv.conf','etc/imortal/openssl.cnf','etc/imortal/ca-bundle.pem','etc/imortal/trust-candidate.json','usr/share/licenses/imortal-ca-corpus.txt'}|{'lib/x86_64-linux-gnu/'+n for n in ('libnss_dns.so.2','libnss_files.so.2','libresolv.so.2')}
        if network.get('protocol')!='imortal-node-network-resources-candidate-v1' or set(network.get('files',{}))!=allowed or any(network.get(k) is not False for k in ('independent_trust_policy_approved','revocation_monitoring_accepted','public_dns_accepted','live_provider_network_accepted','production_ready','live_signing_enabled')):raise ValueError('UNAPPROVED_NETWORK_PROFILE_REQUIRED')
        elf.inventory(network_resources/'files',network)
        validate_network_config_content(network_resources/'files')
        if network.get('resolver_profile')!='loopback-only-diagnostic-not-production-dns':raise ValueError('EXACT_DIAGNOSTIC_RESOLVER_PROFILE_REQUIRED')
        for name,row in network['nss_metadata'].items():
            if any(needed not in libraries and 'lib/x86_64-linux-gnu/'+needed not in allowed for needed in row['needed']):raise ValueError('NSS_DEPENDENCY_MISSING')
        for name,item in network['files'].items():
            if item.get('mode')!=(0o555 if name.startswith('lib/') else 0o444):raise ValueError('READONLY_NETWORK_RESOURCE_MODE_REQUIRED')
            if name in entries and entries[name][1]!=item['sha256']:raise ValueError('NETWORK_RESOURCE_COLLISION')
            entries[name]=(network_resources/'files'/name,item['sha256'],item['mode'])
    # Do not let ambient TMPDIR select Windows-backed or operator workspace
    # storage. Exact stage/readback modes remain mandatory on this scratch root.
    with tempfile.TemporaryDirectory(prefix='imortal-node-image-',dir='/tmp') as temp:
        temp=Path(temp);stage=temp/'root';stage.mkdir();files={}
        for name in EMPTY_DIRS:(stage/name).mkdir()
        if network_resources is not None:(stage/'etc/imortal/empty-certs').mkdir(parents=True)
        for name,(source,pin,mode) in sorted(entries.items()):
            data=elf.read(source)
            if elf.sha(data)!=pin:raise ValueError('NODE_RUNTIME_INPUT_CHANGED')
            component_name = name.removeprefix('opt/imortal-receiver/')
            if component_name != name and len(data) != m['files'][component_name]['size']:
                raise ValueError('COMPONENT_FILE_SIZE_MISMATCH')
            p=stage/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data);p.chmod(mode);files[name]={'sha256':pin,'size':len(data),'mode':mode}
        for p in sorted(stage.rglob('*'),reverse=True):
            if p.is_dir():p.chmod(0o555)
        stage.chmod(0o555);tree(stage,files);output.mkdir(mode=0o700);image=output/'receiver-runtime.squashfs'
        subprocess.run(['/usr/bin/mksquashfs',str(stage),str(image),'-noappend','-all-root','-root-mode','0555','-no-xattrs','-no-exports','-comp','xz','-processors','1','-mkfs-time','0','-all-time','0','-no-progress'],check=True,capture_output=True,timeout=300,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        # I_Mortal: nonroot extraction applies its umask to archive file modes.
        # Keep the parent/private temporary directory restricted; normalize only
        # this child so exact readback modes remain independently checkable.
        subprocess.run(['/usr/bin/unsquashfs','-no-progress','-processors','1','-no-xattrs','-d',str(temp/'readback'),str(image)],check=True,capture_output=True,timeout=120,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},umask=0o022)
        tree(temp/'readback',files)
        for source,pin in sources.items():
            if elf.sha(elf.read(source))!=pin:raise ValueError('NODE_SDK_CHANGED')
        elf.inventory(component,m)
        if elf.read(component_manifest,max_bytes=MANIFEST_MAX_BYTES)!=raw:raise ValueError('NODE_COMPONENT_CHANGED')
        if network_resources is not None:
            elf.inventory(network_resources/'files',network)
            if elf.read(network_resources/'network-resources.json',max_bytes=MANIFEST_MAX_BYTES)!=network_raw:raise ValueError('NETWORK_RESOURCES_CHANGED')
        manifest=dict(protocol='imortal-node-receiver-userspace-candidate-v1',files=files,directories={p.relative_to(stage).as_posix():0o555 for p in sorted(stage.rglob('*')) if p.is_dir()},root_mode=0o555,node_sha256=node_sha,component_manifest_sha256=component_pin,
            static_elf_graph={p.as_posix():row for p,row in details.items()},public_sdk_source_sha256={p.as_posix():pin for p,pin in sources.items()},
            exact_local_node_runpath_profile=NODE_RUNPATH,observed_external_node_resources=sorted(resource_names),network_resource_manifest_sha256=network_pin,static_needed_graph_resolved=True,input_binaries_executed=False,
            node_and_static_libraries_packaged=True,dynamic_resources_accepted=False,production_tls_dns_accepted=False,
            operating_system_kernel_packaged=False,supervisor_factory_packaged=False,independent_provenance_accepted=False,
            licenses_accepted=False,hardware_attestation_verified=False,production_ready=False,live_signing_enabled=False)
        (output/'runtime-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
        result=dict(scope='unsigned-local-node-and-static-elf-userspace-review-only',files_verified=len(files),libraries=len(libraries),image_sha256=elf.sha(elf.read(image)),manifest_sha256=elf.sha(elf.read(output/'runtime-manifest.json')),production_ready=False,live_signing_enabled=False)
        (output/'build-review.json').write_text(json.dumps(result,indent=2)+'\n');return result

if __name__=='__main__':
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('node','component','component-manifest','output'):parser.add_argument('--'+name,type=Path,required=True)
    for name in ('node-sha','component-pin'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--network-resources',type=Path);parser.add_argument('--network-pin')
    try:print(json.dumps(build(**vars(parser.parse_args()))))
    except Exception:raise SystemExit('NODE_RUNTIME_BUILD_FAILED; any staging remains unapproved') from None
