"""I_Mortal operator-only loader compatibility review, never runtime admission."""
import json,re

EXPECTED_ARGS=['imortal-model-principal','-I','-S','-B','/proc/self/fd/4']
EXPECTED_ENV=['LD_LIBRARY_PATH=/opt/imortal-python31216/lib',
 'OPENSSL_CONF=/etc/imortal-openssl.cnf','OPENSSL_MODULES=/tmp/no-provider-modules',
 'SSL_CERT_FILE=/etc/imortal/ca-bundle.pem','SSL_CERT_DIR=/tmp/empty-certs','LC_ALL=C']

def literal_array(source,name):
    if type(source) is not str or len(source)>32768:raise ValueError('BOUNDED_PUBLIC_LOADER_SOURCE_REQUIRED')
    matches=list(re.finditer(r'char \*const '+re.escape(name)+r'\[\]\s*=\s*\{([^{}]*)\};',source))
    if len(matches)!=1:raise ValueError('EXACT_LITERAL_LOADER_ARRAY_REQUIRED')
    body=matches[0][1]
    token=r'"(?:[^"\\\r\n]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"'
    if re.fullmatch(r'\s*(?:'+token+r'\s*,\s*)+NULL\s*',body) is None:
        raise ValueError('LITERAL_ONLY_LOADER_ARRAY_REQUIRED')
    return [json.loads(value) for value in re.findall(token,body)]

def review(manifest,source):
    if (type(manifest) is not dict or type(manifest.get('files')) is not dict
        or not 1<=len(manifest['files'])<=2048):raise ValueError('BOUNDED_IMAGE_MANIFEST_REQUIRED')
    args=literal_array(source,'args');environment=literal_array(source,'environment')
    if args!=EXPECTED_ARGS or environment!=EXPECTED_ENV:
        raise ValueError('PRINCIPAL_LOADER_SOURCE_PROFILE_CHANGED')
    if 'type==SOCK_SEQPACKET' not in source or 'passcred==1' not in source:
        raise ValueError('PRINCIPAL_CHANNEL_PROFILE_CHANGED')
    files=set(manifest['files'])
    if any(type(name) is not str or name.startswith('/') or '..' in name.split('/') for name in files):
        raise ValueError('CANONICAL_IMAGE_NAMES_REQUIRED')
    required=('etc/imortal-openssl.cnf','etc/imortal/ca-bundle.pem')
    missing=[name for name in required if name not in files]
    blockers=['PRINCIPAL_SEQPACKET_CHANNELS_ARE_NOT_THREE_BROKER_PIPES',
        'BROKER_SPECIFIC_SEALED_BOOTSTRAP_NOT_ACCEPTED',
        'IMMUTABLE_POINT_OF_USE_IMAGE_AND_FILTER_ADMISSION_REQUIRED',
        'INDEPENDENT_PEER_EPOCH_AND_REPLAY_STORE_ADMISSION_REQUIRED']
    if missing:blockers.append('PRINCIPAL_LOADER_REQUIRED_TLS_FILES_MISSING')
    return dict(title='I_Mortal Python broker bootstrap compatibility review',
        existing_loader_role='protected principal; not broker pipe bootstrap',
        fixed_python_isolation_arguments_verified=True,
        existing_channel_kind='two Unix SEQPACKET/PASSCRED channels',
        broker_channel_kind='three exclusive nonblocking anonymous pipes',
        required_principal_files_missing=missing,
        required_principal_runtime_directories=['/tmp/no-provider-modules','/tmp/empty-certs'],
        blockers=blockers,reuse_existing_principal_loader_for_broker_allowed=False,
        source_or_manifest_authenticates_runtime=False,production_ready=False,live_signing_enabled=False)
