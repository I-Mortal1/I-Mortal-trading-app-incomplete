"""I_Mortal bounded APK/AAB content checks; not signature/R8/device acceptance."""
import hashlib
import importlib.util
import io
from pathlib import Path,PurePosixPath
import stat
import unicodedata
import zipfile

spec=importlib.util.spec_from_file_location('apk_material',Path(__file__).with_name('private_material.py'))
material=importlib.util.module_from_spec(spec);spec.loader.exec_module(material)
FORBIDDEN={'.git','.aws','.codex','.agents','.env','mapping.txt','mapping.xml','obfuscar.xml',
           'credentials.json','secrets.json','id_rsa','id_ed25519','id_ecdsa','id_dsa'}
SOURCE_SUFFIXES={'.kt','.kts','.java','.cs','.swift','.py','.pyc','.pdb','.map',
                 '.key','.pem','.p12','.pfx','.jks','.keystore','.o','.obj','.sym','.dbg','.dwo','.dwp'}

def _assert_member_topology(rows):
    """Reject extraction-ambiguous file/directory layouts without reading payloads."""
    files=set();parents=set();seen=set();total=0
    for row in rows:
        # Match the supported APK/AAB methods before invoking any decompressor.
        if row.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
            raise ValueError('APK_COMPRESSION_METHOD_REJECTED')
        if row.flag_bits&1:raise ValueError('APK_ENCRYPTED_MEMBER_REJECTED')
        if not 0<=row.file_size<=8*1024*1024:raise ValueError('APK_MEMBER_BOUNDS')
        total+=row.file_size
        if total>64*1024*1024:raise ValueError('APK_TOTAL_BOUNDS')
        name=row.filename
        normalized=name.removesuffix('/')
        if (not normalized or name!=row.orig_filename or '\\' in name or '\0' in name
            or name.startswith('/') or ':' in name or any(p in ('','.', '..') for p in normalized.split('/'))
            or any(ord(c)<32 for c in name)):
            raise ValueError('APK_MEMBER_PATH_INVALID')
        material.assert_production_member_name(normalized)
        # Match compatibility aliases without folding Android's legitimate case variants.
        name=unicodedata.normalize('NFKC',normalized)
        if not name or len(name)>4096 or name in seen:raise ValueError('APK_MEMBER_PATH_INVALID')
        seen.add(name)
        kind=stat.S_IFMT(row.external_attr>>16)
        directory=row.is_dir()
        if directory and row.file_size:raise ValueError('APK_DIRECTORY_PAYLOAD_REJECTED')
        if kind not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('APK_SPECIAL_MEMBER_REJECTED')
        if (kind==stat.S_IFREG and directory) or (kind==stat.S_IFDIR and not directory):
            raise ValueError('APK_MEMBER_TYPE_MISMATCH')
        parts=name.split('/')
        folded = [part.casefold() for part in parts]
        if (any(part in FORBIDDEN or part.startswith('.env') for part in folded)
                or PurePosixPath(folded[-1]).suffix in SOURCE_SUFFIXES):
            raise ValueError('APK_PRIVATE_OR_SOURCE_MEMBER_REJECTED')
        if len(parts)>64:raise ValueError('APK_MEMBER_PATH_INVALID')
        prefixes=['/'.join(parts[:i]) for i in range(1,len(parts))]
        if any(parent in files for parent in prefixes) or (not directory and name in parents):
            raise ValueError('APK_MEMBER_TOPOLOGY_CONFLICT')
        parents.update(prefixes)
        if not directory:files.add(name)

def _inspect_archive(raw,kind):
    if kind not in ('apk','aab'):raise ValueError('ANDROID_ARCHIVE_KIND_REQUIRED')
    if type(raw) is not bytes or len(raw)>64*1024*1024:raise ValueError('BOUNDED_APK_REQUIRED')
    case_seen=set();case_variants=0;total=0;members={};has_dex=False;has_manifest=False;has_config=False
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            rows=archive.infolist()
            if not 1<=len(rows)<=4096:raise ValueError('APK_ENTRY_BOUNDS')
            _assert_member_topology(rows)
            for row in rows:
                name=row.filename;normalized=name.rstrip('/')
                # Android resource names are case-sensitive; AAPT legitimately
                # emits case-distinct paths. Never extract this ZIP to disk.
                case_variants+=normalized.casefold() in case_seen
                case_seen.add(normalized.casefold())
                mode=row.external_attr>>16
                if stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('APK_SPECIAL_MEMBER_REJECTED')
                if row.flag_bits&1:raise ValueError('APK_ENCRYPTED_MEMBER_REJECTED')
                if row.file_size>8*1024*1024 or row.file_size<0:raise ValueError('APK_MEMBER_BOUNDS')
                total+=row.file_size
                if total>64*1024*1024:raise ValueError('APK_TOTAL_BOUNDS')
                if row.is_dir():
                    if row.file_size:raise ValueError('APK_DIRECTORY_PAYLOAD_REJECTED')
                    continue
                with archive.open(row) as stream:data=stream.read(8*1024*1024+1)
                if len(data)!=row.file_size:raise ValueError('APK_MEMBER_BOUNDS')
                # Binary entries also receive the bounded container recognizer.
                # Its format/encoding limits remain an explicit acceptance gap.
                material.assert_public_content(name,data)
                material.assert_encoded_public_content(data)
                if kind=='apk':
                    has_manifest|=name=='AndroidManifest.xml'
                    has_dex|=name.startswith('classes') and name.endswith('.dex') and '/' not in name
                else:
                    has_config|=name=='BundleConfig.pb'
                    has_manifest|=name=='base/manifest/AndroidManifest.xml'
                    has_dex|=name=='base/dex/classes.dex'
                members[hashlib.sha256(name.encode()).hexdigest()]=hashlib.sha256(data).hexdigest()
    except (zipfile.BadZipFile,NotImplementedError,RuntimeError,UnicodeError):
        raise ValueError('APK_ARCHIVE_INVALID') from None
    if kind=='aab'and not(has_config and has_manifest and has_dex):raise ValueError('AAB_CONFIG_BASE_MANIFEST_AND_DEX_REQUIRED')
    if not has_manifest or not has_dex:raise ValueError('APK_MANIFEST_AND_DEX_REQUIRED')
    result={'scope':'bounded-'+kind+'-archive-content-not-runtime-acceptance',
        kind+'_sha256':hashlib.sha256(raw).hexdigest(),'member_name_hash_to_content_hash':members,
        'files_checked':len(members),'uncompressed_bytes':total,'archive_content_checks_passed':True,
        'case_distinct_paths':case_variants,'archive_extracted':False,
        'signature_verified':False,'r8_verified':False,'device_tested':False,
        'universal_secret_absence_proven':False,'production_ready':False,'live_signing_enabled':False}
    if kind=='aab':result.update(protobuf_structure_verified=False,store_metadata_mapping_upload_approved=False)
    return result

def inspect_apk(raw):
    return _inspect_archive(raw,'apk')

def inspect_aab(raw):
    # I_Mortal: scan metadata as well as distributable module contents. In
    # particular, embedded proguard.map remains denied by the private-map rule;
    # do not silently exempt store metadata or rewrite an already signed bundle.
    return _inspect_archive(raw,'aab')
