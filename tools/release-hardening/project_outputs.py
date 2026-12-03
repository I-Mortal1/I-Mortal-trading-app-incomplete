"""Bounded local generated-artifact verification; not release/TEE authorization."""
import hashlib
from html.parser import HTMLParser
import importlib.util
from pathlib import Path
import io
import json
import os
from pathlib import PurePosixPath
import re
import stat
import unicodedata
import zipfile

_spec=importlib.util.spec_from_file_location('release_private_material',Path(__file__).with_name('private_material.py'))
_material=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_material)
assert_public_content=_material.assert_public_content

HEX=re.compile(r'[a-f0-9]{64}\Z')
LIMIT=256*1024*1024
BROKER_DEPENDENCY_PINS='tools/release-hardening/I_Mortal-broker-dependencies.json'
BROKER_DEPENDENCY_NAMES=('dex-session-deployment.mjs','dex-session.mjs','eravm-code-review.mjs','tool-pins.json')
BROKER_DEPENDENCY_IMPORTS={
    'src/official-cli-market.mjs':('exchange-cli-tools/tool-pins.json','tool-pins.json'),
    'src/session-swap-preflight.mjs':('wallet-contracts/custody/dex-session-deployment.mjs','dex-session-deployment.mjs'),
}
BROKER_PREFLIGHT_IMPORTERS=('swap-preflight.mjs','session-swap-preflight.mjs')
BROKER_PREFLIGHT_DEPENDENCIES=('I_Mortal-evm-history-wire.mjs','pinned-gateway.mjs')
BROKER_WEBROOT_IMPORTS={
    'src/I_Mortal-transaction-record.mjs':('transaction-explorer.mjs',),
    'src/public-native-reply.mjs':('bankr-chat-intents.mjs','trading-reply-envelope.mjs','trading-result-policy.mjs'),
    'src/treasury-jit-signing.mjs':('signing-jit-gate.mjs',),
}
BROKER_WEBROOT_TRANSITIVE_IMPORTS={
    'bankr-chat-intents.mjs':('trade-expiry.mjs',),
    'trading-reply-envelope.mjs':('trading-public-errors.mjs',),
    'trading-result-policy.mjs':('agent-trade-performance.mjs','exchange-connection-routes.mjs','trade-expiry.mjs'),
}
WALLET_STOP_ENTRYPOINTS=('bankr-chat.js','exchange-scanner.js','agent-trade-dashboard.js')
WALLET_STOP_IMPORTS={
    'bankr-chat.js':('agent-trade-stop.mjs','native-trading-bridge.mjs'),
    'exchange-scanner.js':('agent-trade-stop.mjs','native-trading-bridge.mjs'),
    'agent-trade-dashboard.js':('native-trading-bridge.mjs','wallet-preferences.mjs',
                                'agent-trade-performance.mjs'),
    'native-trading-bridge.mjs':('native-trading-transport.mjs','trading-reply-envelope.mjs',
                                'trading-result-policy.mjs'),
    'trading-reply-envelope.mjs':BROKER_WEBROOT_TRANSITIVE_IMPORTS['trading-reply-envelope.mjs'],
    'trading-result-policy.mjs':BROKER_WEBROOT_TRANSITIVE_IMPORTS['trading-result-policy.mjs'],
}
WALLET_HISTORY_ENTRYPOINTS=('wallet.js',)
WALLET_HISTORY_IMPORTS={
    'wallet.js':('wallet-transactions.js',),
    'wallet-transactions.js':('wallet-api.mjs','wallet-preferences.mjs','transaction-view.mjs',
                              'transaction-history-model.mjs','native-trading-bridge.mjs'),
    'transaction-history-model.mjs':('transaction-explorer.mjs',),
}
WALLET_QUOTE_IMPORTS={
    'wallet.js':('wallet-route-quote.mjs',),
    'wallet-route-quote.mjs':('network-directory.mjs','wallet-execution.mjs'),
    'wallet-execution.mjs':('bankr-chat-intents.mjs','network-directory.mjs'),
    'bankr-chat-intents.mjs':('trade-expiry.mjs',),
}
_IMPORT_TRIVIA=re.compile(r'(?:[ \t\r\n]+|//[^\r\n]*|/\*[\s\S]*?\*/)')
_JS_IDENTIFIER=r'[A-Za-z_$][A-Za-z0-9_$]*'
_NAMED_IMPORT=rf'{_JS_IDENTIFIER}(?:\s+as\s+{_JS_IDENTIFIER})?'
_NAMED_IMPORTS=rf'\{{\s*(?:{_NAMED_IMPORT}(?:\s*,\s*{_NAMED_IMPORT})*\s*,?)?\s*\}}'
_NAMESPACE_IMPORT=rf'\*\s*as\s+{_JS_IDENTIFIER}'
_IMPORT_BINDINGS=rf'(?:{_JS_IDENTIFIER}\s*,\s*)?(?:{_NAMED_IMPORTS}|{_NAMESPACE_IMPORT})|{_JS_IDENTIFIER}'
_STATIC_IMPORT=re.compile(
    rf"""\bimport\b\s*(?:(?P<bindings>{_IMPORT_BINDINGS})\s*\bfrom\b\s*)?"""
    r"""(?P<quote>['"])(?P<path>[^'"\\\r\n]+)(?P=quote)"""
    r"""(?:\s*with\b\s*\{\s*(?:type|'type'|"type")\s*:\s*(?P<json_quote>['"])json(?P=json_quote)\s*,?\s*\})?"""
    r"""[ \t]*(?:;|(?=[\r\n]|\Z))"""
)


def _static_import_declarations(source,*,allow_query=False):
    """Read the leading static import forms used by the reviewed modules."""
    cursor=0
    declarations=set()
    while True:
        trivia=_IMPORT_TRIVIA.match(source,cursor)
        if trivia:
            cursor=trivia.end()
            continue
        declaration=_STATIC_IMPORT.match(source,cursor)
        if not declaration:
            return declarations
        cursor=declaration.end()
        specifier=declaration['path']
        if allow_query:
            path,separator,query=specifier.partition('?')
            if separator and re.fullmatch(r'[A-Za-z0-9._=-]+',query):
                specifier=path
        declarations.add((specifier,declaration['bindings'] is None))


class _WalletEntrypoints(HTMLParser):
    _INERT_ELEMENTS=('template','noscript')

    def __init__(self):
        super().__init__()
        self.module_sources=[]
        self._inert=[]

    def handle_starttag(self,tag,attributes):
        if tag in self._INERT_ELEMENTS and (not self._inert or self._inert[-1]=='template'):
            self._inert.append(tag)
        if self._inert or tag!='script':
            return
        attrs=dict(attributes)
        src=attrs.get('src')
        if (len(attrs)==len(attributes) and attrs.get('type')=='module'
                and isinstance(src,str)
                and re.fullmatch(r'/[a-z-]+\.js(?:\?[A-Za-z0-9._=-]+)?',src)):
            self.module_sources.append(src.split('?',1)[0])

    def handle_endtag(self,tag):
        if self._inert and self._inert[-1]==tag:
            self._inert.pop()

    def handle_startendtag(self,tag,attributes):
        # A trailing slash does not close these non-void HTML elements.
        if tag in self._INERT_ELEMENTS:
            self.handle_starttag(tag,attributes)


def verify_wallet_stop_dependencies(web_root,web_files,generated_read):
    """Verify installed wallet stop, dashboard, history and quote assets."""
    groups=(
        ('WALLET_STOP',WALLET_STOP_ENTRYPOINTS,WALLET_STOP_IMPORTS),
        ('WALLET_HISTORY',WALLET_HISTORY_ENTRYPOINTS,WALLET_HISTORY_IMPORTS),
        ('WALLET_QUOTE',('wallet.js',),WALLET_QUOTE_IMPORTS),
    )
    for label,_,imports in groups:
        required={'wallet.html',*imports,*(target for targets in imports.values() for target in targets)}
        if not required<=web_files.keys():
            raise ValueError(label+'_DEPENDENCY_REQUIRED')

    def source(name):
        raw=generated_read(web_root/name)
        if hashlib.sha256(raw).hexdigest()!=web_files[name]:
            raise ValueError('GENERATED_FILE_HASH_MISMATCH')
        return raw.decode('utf-8')

    parser=_WalletEntrypoints()
    parser.feed(source('wallet.html'))
    parser.close()
    for label,entrypoints,imports in groups:
        if any(parser.module_sources.count('/'+name)!=1 for name in entrypoints):
            raise ValueError(label+'_ENTRYPOINT_REQUIRED')
        for importer,targets in imports.items():
            declarations=_static_import_declarations(source(importer),allow_query=True)
            # The wallet entrypoint loads its history controller for side effects.
            side_effect_only=label=='WALLET_HISTORY' and importer=='wallet.js'
            if any(('./'+target,side_effect_only) not in declarations for target in targets):
                raise ValueError(label+'_IMPORT_MISMATCH')

def verify_broker_webroot_dependencies(agent_root,web_root,agent_files,web_files,generated_read):
    """Verify the paired output inventories and the reviewed wallet import paths."""
    for folder,files,imports,prefix in (
        (agent_root,agent_files,BROKER_WEBROOT_IMPORTS,'../../account-authentication-host/wwwroot/'),
        (web_root,web_files,BROKER_WEBROOT_TRANSITIVE_IMPORTS,'./'),
    ):
        for importer,targets in imports.items():
            if importer not in files or any(target not in web_files for target in targets):
                raise ValueError('BROKER_WEBROOT_DEPENDENCY_REQUIRED')
            raw=generated_read(folder/importer)
            if hashlib.sha256(raw).hexdigest()!=files[importer]:
                raise ValueError('GENERATED_FILE_HASH_MISMATCH')
            declarations=_static_import_declarations(raw.decode('utf-8'))
            if any((prefix+target,False) not in declarations for target in targets):
                raise ValueError('BROKER_WEBROOT_IMPORT_MISMATCH')

def verify_broker_dependencies(root,agent_root,agent,reader,generated_read):
    """Verify relocated modules and the current swap preflight dependency links."""
    pins=json.loads(reader(root,BROKER_DEPENDENCY_PINS,4096))
    if type(pins) is not dict or set(pins)!=set(BROKER_DEPENDENCY_NAMES):
        raise ValueError('BROKER_DEPENDENCY_ROSTER_REQUIRED')
    files=agent['files']
    if {name for name in files if name.startswith('src/dependencies/')}!={
            'src/dependencies/'+name for name in BROKER_DEPENDENCY_NAMES}:
        raise ValueError('BROKER_DEPENDENCY_ROSTER_REQUIRED')
    for name in BROKER_DEPENDENCY_NAMES:
        digest=pins[name]
        directory='exchange-cli-tools' if name=='tool-pins.json' else 'wallet-contracts/custody'
        source=reader(root,f'components/{directory}/{name}',LIMIT)
        member='src/dependencies/'+name
        if (type(digest) is not str or hashlib.sha256(source).hexdigest()!=digest
                or agent.get('sources',{}).get(member)!=digest):
            raise ValueError('BROKER_DEPENDENCY_SOURCE_MISMATCH')
        if name=='tool-pins.json' and files[member]!=digest:
            raise ValueError('BROKER_DEPENDENCY_DATA_MISMATCH')
    imports=dict(BROKER_DEPENDENCY_IMPORTS)
    imports['src/dependencies/dex-session-deployment.mjs']=(None,'dex-session.mjs')
    for importer,(old,target) in imports.items():
        if importer not in files:raise ValueError('BROKER_DEPENDENCY_IMPORT_MISMATCH')
        raw=generated_read(agent_root/importer)
        if hashlib.sha256(raw).hexdigest()!=files[importer]:
            raise ValueError('GENERATED_FILE_HASH_MISMATCH')
        data=raw.decode('utf-8')
        targets=(target,) if old else (target,'eravm-code-review.mjs')
        prefix='./dependencies/' if old else './'
        declarations=_static_import_declarations(data)
        if (old and '../../'+old in data or any((prefix+item,False) not in declarations for item in targets)):
            raise ValueError('BROKER_DEPENDENCY_IMPORT_MISMATCH')

    for name in (*BROKER_PREFLIGHT_IMPORTERS,*BROKER_PREFLIGHT_DEPENDENCIES):
        member='src/'+name
        if member not in files:
            raise ValueError('BROKER_PREFLIGHT_DEPENDENCY_REQUIRED')
        source=reader(root,'components/local-trading-agent/'+member,LIMIT)
        if hashlib.sha256(source).hexdigest()!=agent.get('sources',{}).get(member):
            raise ValueError('BROKER_PREFLIGHT_SOURCE_MISMATCH')
        generated=generated_read(agent_root/member)
        if hashlib.sha256(generated).hexdigest()!=files[member]:
            raise ValueError('GENERATED_FILE_HASH_MISMATCH')
        if name in BROKER_PREFLIGHT_IMPORTERS:
            declarations=_static_import_declarations(generated.decode('utf-8'))
            if any(('./'+target,False) not in declarations for target in BROKER_PREFLIGHT_DEPENDENCIES):
                raise ValueError('BROKER_PREFLIGHT_IMPORT_MISMATCH')

def require_protected_broker_classification(value):
    """Construction metadata check, never runtime/loader authorization."""
    if (type(value) is not dict or any(type(k) is not str for k in value)
            or type(value.get('runtimeRole')) is not str or value['runtimeRole']!='protected-broker'
            or any(value.get(flag) is not False for flag in ('agentOrModelMountAllowed',
                'operativePolicyExclusionVerified','independentRuntimeAdmissionAccepted'))):
        raise ValueError('PROTECTED_BROKER_CLASSIFICATION_REQUIRED')

def require_broker_package_manifest(metadata,files):
    """Inspect actual public package metadata, not inventory exclusion claims."""
    if (type(metadata) is not dict or any(type(name) is not str for name in metadata)
            or type(metadata.get('scripts')) is not dict
            or metadata['scripts'] or 'bin' in metadata or type(files) is not dict
            or 'package.json' not in files or any(type(name) is not str for name in files)):
        raise ValueError('BROKER_COMMAND_FREE_PACKAGE_REQUIRED')
    if any(name.startswith('scripts/') and name not in
            ('scripts/native-worker.mjs','scripts/agent-trading-worker.mjs') for name in files):
        raise ValueError('BROKER_OPERATOR_SCRIPT_EXCLUDED_REQUIRED')

def private_or_source_artifact(name, *, allow_compiled=False):
    path=PurePosixPath(name)
    parts=[part.lower() for part in path.parts]
    forbidden={'.git','.aws','.codex','.agents','.npmrc','.netrc','.pypirc',
        'mapping.txt','mapping.xml','obfuscar.xml','credentials.json','secrets.json',
        'id_rsa','id_ed25519','id_ecdsa','id_dsa','.ds_store'}
    suffixes={'.pdb','.py','.pyc','.cs','.fs','.vb','.java','.swift','.kt','.kts',
            '.c','.cc','.cpp','.h','.hpp','.go','.rs','.ts','.tsx','.jsx',
            '.o','.obj','.a','.key','.pem','.pfx','.p12','.jks','.keystore',
            '.exe','.dll','.so','.dylib','.node','.wasm'}
    if allow_compiled:
        # The pinned account-access bundle contains reviewed .NET assemblies
        # and Python extensions. Browser/agent generated assets may not.
        suffixes-={'.dll','.so'}
    public_formats={'.html','.js','.mjs','.css','.json','.png','.jpg','.jpeg',
                    '.svg','.mp4','.avi','.woff2','.txt'}
    if allow_compiled:public_formats|={'.dll','.so'}
    known_format=(path.suffix.lower() in public_formats or
                  bool(re.fullmatch(r'(?:dist/)?market/icons/[a-f0-9]{64}',name)))
    return (not known_format or any(part in forbidden or part.startswith('.env') or part.endswith('.dsym')
                or part.startswith('appsettings.') for part in parts)
        or bool(re.search(r'\.map(?:\.|$)',path.name,re.IGNORECASE))
        or path.suffix.lower() in suffixes)


def relative_name(name):
    if type(name) is not str or not name or len(name) > 4096:
        raise ValueError('UNSAFE_GENERATED_ARTIFACT_PATH')
    try:
        encoded_length = len(name.encode('utf-8'))
    except UnicodeError:
        raise ValueError('UNSAFE_GENERATED_ARTIFACT_PATH') from None
    if (encoded_length > 4096 or '\\' in name or '\0' in name
            or PurePosixPath(name).is_absolute() or any(p in ('','.','..') for p in name.split('/'))
            or PurePosixPath(name).as_posix()!=name):
        raise ValueError('UNSAFE_GENERATED_ARTIFACT_PATH')
    return name


def closed_tree(folder,expected):
    info=folder.lstat()
    reparse = stat.FILE_ATTRIBUTE_REPARSE_POINT
    if (not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & reparse
            or folder.resolve()!=folder):
        raise ValueError('UNSAFE_GENERATED_ROOT')
    expected_files = set()
    expected_directories = set()
    for name in expected:
        relative_name(name)
        if name in expected_files:
            raise ValueError('DUPLICATE_GENERATED_ARTIFACT_PATH')
        expected_files.add(name)
        if len(expected_files) + len(expected_directories) > 20000:
            raise ValueError('GENERATED_TREE_LIMIT')
        for parent in PurePosixPath(name).parents:
            if parent == PurePosixPath('.'):
                break
            expected_directories.add(parent.as_posix())
            if len(expected_files) + len(expected_directories) > 20000:
                raise ValueError('GENERATED_TREE_LIMIT')
    actual=set();directories=set();portable_names=set()
    pending = [(folder, (info.st_dev, info.st_ino))]
    count = 0
    while pending:
        directory, identity = pending.pop()
        current = directory.lstat()
        if (not stat.S_ISDIR(current.st_mode) or getattr(current, 'st_file_attributes', 0) & reparse
                or (current.st_dev, current.st_ino) != identity):
            raise ValueError('GENERATED_DIRECTORY_CHANGED')
        with os.scandir(directory) as entries:
            for entry in entries:
                path = directory / entry.name
                count += 1
                if count > 20000:
                    raise ValueError('GENERATED_TREE_LIMIT')
                info = path.lstat()
                if getattr(info, 'st_file_attributes', 0) & reparse:
                    raise ValueError('LINKED_OR_SPECIAL_GENERATED_ARTIFACT')
                name = path.relative_to(folder).as_posix()
                portable_name = unicodedata.normalize('NFKC', name).casefold()
                if portable_name in portable_names:
                    raise ValueError('AMBIGUOUS_GENERATED_ARTIFACT_PATH')
                portable_names.add(portable_name)
                if stat.S_ISDIR(info.st_mode):
                    directories.add(name)
                    pending.append((path, (info.st_dev, info.st_ino)))
                elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    actual.add(name)
                else:
                    raise ValueError('LINKED_OR_SPECIAL_GENERATED_ARTIFACT')
    if actual!=expected_files:raise ValueError('UNEXPECTED_OR_MISSING_GENERATED_ARTIFACT')
    if directories!=expected_directories:raise ValueError('UNEXPECTED_OR_MISSING_GENERATED_DIRECTORY')


def verify_generated_snapshot(root,output,hashes,reader):
    """Recheck the originally reviewed bytes, never trust replacement manifests."""
    folders=('components/account-authentication-host',
             'components/local-trading-agent','connected-demo')
    archive='I-Mortal-obfuscated-demo.zip'
    if type(hashes) is not dict or not hashes or len(hashes)>20000:
        raise ValueError('GENERATED_SNAPSHOT_REQUIRED')
    for name,digest in hashes.items():
        relative_name(name)
        if (type(digest) is not str or not HEX.fullmatch(digest)
                or not (name==archive or any(name.startswith(f+'/') for f in folders))):
            raise ValueError('INVALID_GENERATED_SNAPSHOT')
    if archive not in hashes:raise ValueError('GENERATED_ARCHIVE_REQUIRED')
    expected_trees = {}
    for folder in folders:
        expected={name[len(folder)+1:] for name in hashes if name.startswith(folder+'/')}
        if not expected:raise ValueError('GENERATED_TREE_REQUIRED')
        expected_trees[folder] = expected
        closed_tree(output/folder,expected)
    for name,digest in hashes.items():
        path=output/name
        info=path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1
                or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError('UNSAFE_GENERATED_FILE')
        raw=reader(root,path.relative_to(root).as_posix(),512*1024*1024 if name==archive else LIMIT)
        if hashlib.sha256(raw).hexdigest()!=digest:
            raise ValueError('GENERATED_PAYLOAD_CHANGED_DURING_REVIEW')
    for folder, expected in expected_trees.items():
        closed_tree(output / folder, expected)


def verify_generated(root,output,mail):
    hashes={}
    def raw(path,limit=LIMIT):
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError('UNSAFE_GENERATED_FILE')
        value=mail.public_file(root,path.relative_to(root).as_posix(),limit)
        if path.suffix.lower()!='.zip':assert_public_content(path.name,value)
        return value
    def pairs(items):
        result={}
        for name,value in items:
            if name in result:raise ValueError('DUPLICATE_GENERATED_JSON_FIELD')
            result[name]=value
        return result
    def document(path):
        data=raw(path,1024*1024)
        value=json.loads(data,object_pairs_hook=pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('NONFINITE_GENERATED_JSON')))
        if type(value) is not dict:raise ValueError('GENERATED_DOCUMENT_REQUIRED')
        hashes[path.relative_to(output).as_posix()]=hashlib.sha256(data).hexdigest()
        return value
    def file_map(folder,mapping):
        if type(mapping) is not dict or not mapping or len(mapping)>10000:
            raise ValueError('COMPLETE_GENERATED_FILE_MAP_REQUIRED')
        for name,digest in mapping.items():
            relative_name(name)
            if (type(digest) is not str or not HEX.fullmatch(digest)
                    or private_or_source_artifact(name)):
                raise ValueError('UNSAFE_GENERATED_FILE_OR_DIGEST')
            path=folder/name
            if hashlib.sha256(raw(path)).hexdigest()!=digest:raise ValueError('GENERATED_FILE_HASH_MISMATCH')
            hashes[path.relative_to(output).as_posix()]=digest
    def web(folder,metadata):
        row=document(metadata)
        if (row.get('protocol')!='imortal-web-hardening-inventory-v2'
                or row.get('tool')!={'name':'esbuild','version':'0.28.2'}
                or row.get('obfuscator')!={'name':'javascript-obfuscator','version':'5.9.0'}):
            raise ValueError('PINNED_WEB_TRANSFORMATION_REQUIRED')
        for flag in ('sourceMapsPublished','signingPerformed','workloadAttested','productionReady','liveSigningEnabled'):
            if row.get(flag) is not False:raise ValueError('INVALID_GENERATED_WEB_CLAIM')
        file_map(folder,row.get('files'))
        own=[name for name in row['files'] if not name.startswith('vendor/')]
        expected={name for name in own if PurePosixPath(name).suffix.lower() in ('.js','.mjs')}
        transformed=row.get('obfuscatedFiles')
        if (type(transformed) is not list or any(type(x) is not str for x in transformed)
                or len(transformed)!=len(set(transformed)) or set(transformed)!=expected):
            raise ValueError('INCOMPLETE_WEB_TRANSFORMATION_MAP')
        count=len(expected)+sum(PurePosixPath(name).suffix.lower()=='.css' for name in own)
        if type(row.get('transformedFiles')) is not int or row['transformedFiles']!=count:
            raise ValueError('INVALID_WEB_TRANSFORMATION_COUNT')
        closed_tree(folder,row['files'])
        return row
    web_root=output/'components/account-authentication-host'
    browser=web(web_root/'wwwroot',web_root/'hardening-inventory.json')
    verify_wallet_stop_dependencies(web_root/'wwwroot',browser['files'],raw)
    # The web builder copies HTML byte for byte.
    source_wallet=mail.public_file(root,'components/account-authentication-host/wwwroot/wallet.html',LIMIT)
    if hashlib.sha256(source_wallet).hexdigest()!=browser['files']['wallet.html']:
        raise ValueError('GENERATED_WALLET_MARKUP_MISMATCH')
    closed_tree(web_root,{'hardening-inventory.json',*('wwwroot/'+name for name in browser['files'])})
    agent_root=output/'components/local-trading-agent'
    agent=document(agent_root/'obfuscation-inventory.json')
    if (agent.get('scope')!='offline-node-runtime-obfuscation-candidate'
            or agent.get('tool')!='javascript-obfuscator' or agent.get('version')!='5.9.0'):
        raise ValueError('PINNED_AGENT_TRANSFORMATION_REQUIRED')
    require_protected_broker_classification(agent)
    for flag in ('operatorPythonScriptsIncluded','operatorDiagnosticScriptsIncluded','packageCommandHooksIncluded',
                 'dependenciesIncluded','runtimeTestsPassed','releaseApproved','productionReady','liveSigningEnabled'):
        if agent.get(flag) is not False:raise ValueError('INVALID_GENERATED_AGENT_CLAIM')
    package_path=agent_root/'package.json'
    metadata=document(package_path)
    require_broker_package_manifest(metadata,agent.get('files'))
    if agent['files']['package.json']!=hashes[package_path.relative_to(output).as_posix()]:
        raise ValueError('BROKER_PACKAGE_METADATA_HASH_MISMATCH')
    file_map(agent_root,agent.get('files'))
    transformed=agent.get('transformed')
    expected={name for name in agent['files'] if PurePosixPath(name).suffix.lower() in ('.js','.mjs')}
    if (type(transformed) is not list or any(type(x) is not str for x in transformed)
            or len(transformed)!=len(set(transformed)) or set(transformed)!=expected):
        raise ValueError('INCOMPLETE_AGENT_TRANSFORMATION_MAP')
    verify_broker_dependencies(root,agent_root,agent,mail.public_file,raw)
    verify_broker_webroot_dependencies(agent_root,web_root/'wwwroot',agent['files'],browser['files'],raw)
    closed_tree(agent_root,{'obfuscation-inventory.json',*agent['files']})
    demo_root=output/'connected-demo'
    demo=web(demo_root/'dist',demo_root/'web-hardening-inventory.json')
    manifest=document(demo_root/'export-manifest.json')
    if (manifest.get('demo_only') is not True or manifest.get('live_recovery_enabled') is not False
            or manifest.get('offline_javascript_obfuscation_applied') is not True or manifest.get('release_approved') is not False):
        raise ValueError('UNAPPROVED_HARDENED_DEMO_REQUIRED')
    file_map(demo_root,manifest.get('files'))
    closed_tree(demo_root,{'export-manifest.json',*manifest['files']})
    for name,digest in demo['files'].items():
        if manifest['files'].get('dist/'+name)!=digest:raise ValueError('DEMO_MANIFEST_DISAGREES')
    if manifest['files'].get('web-hardening-inventory.json')!=hashes['connected-demo/web-hardening-inventory.json']:
        raise ValueError('DEMO_INVENTORY_NOT_BOUND')
    archive=output/'I-Mortal-obfuscated-demo.zip';archive_raw=raw(archive,512*1024*1024)
    expected=dict(manifest['files'],**{'export-manifest.json':hashes['connected-demo/export-manifest.json']})
    with zipfile.ZipFile(io.BytesIO(archive_raw)) as package:
        entries=package.infolist()
        if len(entries)>10000 or len(entries)!=len(expected) or {e.filename for e in entries}!=set(expected):
            raise ValueError('DUPLICATE_OR_UNEXPECTED_ZIP_ENTRY')
        if sum(e.file_size for e in entries)>512*1024*1024:raise ValueError('ZIP_SIZE_LIMIT')
        for entry in entries:
            relative_name(entry.orig_filename)
            if (entry.orig_filename!=entry.filename or entry.flag_bits&1 or entry.file_size>LIMIT
                    or entry.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
                    or stat.S_IFMT(entry.external_attr>>16) not in (0,stat.S_IFREG)):
                raise ValueError('UNSAFE_ZIP_ENTRY')
            digest=hashlib.sha256();size=0;content=bytearray()
            with package.open(entry) as stream:
                while True:
                    chunk=stream.read(65536)
                    if not chunk:break
                    size+=len(chunk)
                    if size>entry.file_size:raise ValueError('ZIP_ENTRY_SIZE_MISMATCH')
                    digest.update(chunk)
                    content.extend(chunk)
            if size!=entry.file_size or digest.hexdigest()!=expected[entry.filename]:raise ValueError('ZIP_ENTRY_HASH_MISMATCH')
            assert_public_content(entry.filename,bytes(content))
    hashes[archive.relative_to(output).as_posix()]=hashlib.sha256(archive_raw).hexdigest()
    return hashes
