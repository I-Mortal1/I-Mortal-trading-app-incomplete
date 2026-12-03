"""I_Mortal closed operator image profile; metadata only, no I/O or authority."""
from pathlib import PurePosixPath
import re

PROVIDERS=frozenset(n+'.cpython-312-x86_64-linux-gnu.so' for n in ('provider_authority','provider_challenges','provider_pairs'))
LIBRARY_ROOTS=frozenset(('_cffi_backend.cpython-312-x86_64-linux-gnu.so','asn1crypto','asn1crypto-1.5.1.dist-info','cffi','cffi-2.1.1.dist-info','cryptography','cryptography-50.0.0.dist-info','idna','idna-3.18.dist-info','pkcs11','pycparser','pycparser-3.11.dist-info','python_pkcs11-0.9.5.dist-info'))
HOST='imortal_host.cpython-312-x86_64-linux-gnu.so'

def select_runtime_components(core,providers,libraries):
    """I_Mortal fixed backend build inputs, never customer package selection.

    The builder separately authenticates inventory/source/artifact hashes.
    Returning metadata does not authorize a workload, key or release.
    """
    if any(type(v) is not dict for v in (core,providers,libraries)):raise ValueError('CLOSED_IMAGE_PROFILE_REQUIRED')
    if len(core)!=131 or HOST not in core or set(providers)!=PROVIDERS or not libraries:raise ValueError('CLOSED_IMAGE_PROFILE_REQUIRED')
    selected={}
    for kind,rows in (('core',core),('providers',providers),('libraries',libraries)):
        for name,pin in rows.items():
            if type(name) is not str or type(pin) is not str or not re.fullmatch('[0-9a-f]{64}',pin):raise ValueError('CLOSED_IMAGE_PROFILE_REQUIRED')
            path=PurePosixPath(name)
            if path.is_absolute() or path.as_posix()!=name or '\\' in name or any(p in ('.','..') or p.startswith('.') or p.lower() in ('credentials','secrets','private-review','__pycache__','test','tests','node_modules') for p in path.parts):raise ValueError('CLOSED_IMAGE_PROFILE_REQUIRED')
            if kind=='core':
                if name==HOST:continue
                if len(path.parts)!=2 or path.parts[0]!='imortal_custody' or not re.fullmatch('[a-z_][a-z0-9_]*\\.cpython-312-x86_64-linux-gnu\\.so',path.name):raise ValueError('CLOSED_IMAGE_PROFILE_REQUIRED')
                destination='application/'+name
            elif kind=='providers':destination='application/'+name
            else:
                if len(path.parts)<2 or path.parts[0]!='libraries' or path.parts[1] not in LIBRARY_ROOTS or path.suffix=='.pyc':raise ValueError('CLOSED_IMAGE_PROFILE_REQUIRED')
                destination=name
            if destination in selected:raise ValueError('CLOSED_IMAGE_PROFILE_REQUIRED')
            selected[destination]=(kind,name,pin)
    return selected
