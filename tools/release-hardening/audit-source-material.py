#!/usr/bin/env python3
"""Bounded first-party source audit. Findings contain paths/codes, never values.

Not proof of universal secret absence. Dependencies/generated release artifacts
need separate exact-artifact scanning. Synthetic fixtures still require review.
"""
import argparse,hashlib,importlib.util,json,os,re,stat
from pathlib import Path
spec=importlib.util.spec_from_file_location('public_material',Path(__file__).with_name('private_material.py'))
material=importlib.util.module_from_spec(spec);spec.loader.exec_module(material)
spec_encoded=importlib.util.spec_from_file_location('encoded_material',Path(__file__).with_name('encoded_material.py'))
encoded=importlib.util.module_from_spec(spec_encoded);spec_encoded.loader.exec_module(encoded)
EXCLUDED={'.git','.codex','.aws','.agents','.local','.cache','node_modules','obj','bin','build','.gradle','__pycache__','artifacts','.venv','venv'}
ASSIGNMENT=re.compile(rb'''(?i)\b(?:private_?key|encrypted_?private_?key|mnemonic|seed_?phrase|api_?secret|smtp_?password|secret_?key|signing_?private_?key|api_?key|access_?token|refresh_?token)\s*[=:]\s*["']([^"'\r\n]{16,4096})["']''')

def inspect(raw):
    codes=[]
    views=[raw,raw.replace(b'\\n',b'\n').replace(b'\\r',b'\r')]
    for encoding in ('utf-16-le','utf-16-be'):
        if '-----BEGIN'.encode(encoding) in raw:
            views.append(raw.decode(encoding,errors='ignore').encode())
    if any(material.PRIVATE_PEM.search(view) for view in views):codes.append('PRIVATE_PEM_REVIEW_REQUIRED')
    if ASSIGNMENT.search(raw):codes.append('LITERAL_SECRET_ASSIGNMENT_REVIEW_REQUIRED')
    return sorted(set(codes)|set(encoded.inspect_encoded(raw)))

def audit(root):
    root=Path(root).resolve(strict=True);files={};findings=[];gaps=[];total=0
    def directory_error(error):
        # Never include exception text: filenames alone are bounded audit metadata.
        relative='<unresolved-directory>'
        try:
            path=Path(error.filename)
            if path.is_absolute():relative=str(path.relative_to(root))
        except (TypeError,ValueError):pass
        gaps.append({'path':relative,'code':'DIRECTORY_ENUMERATION_FAILED'})
    for directory,dirs,names in os.walk(root,followlinks=False,onerror=directory_error):
        base=Path(directory)
        kept=[]
        for name in sorted(dirs):
            if name in EXCLUDED and not (name=='build' and base==root):continue
            p=base/name
            if p.is_symlink():gaps.append({'path':str(p.relative_to(root)),'code':'LINK_NOT_FOLLOWED'})
            else:kept.append(name)
        dirs[:]=kept
        for name in sorted(names):
            p=base/name;relative=str(p.relative_to(root))
            if name in EXCLUDED:continue
            try:
                fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
                try:
                    before=os.fstat(fd)
                    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>8*1024*1024:raise ValueError()
                    with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(8*1024*1024+1)
                    after=os.fstat(fd)
                    if (before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or len(raw)!=before.st_size:raise ValueError()
                finally:os.close(fd)
                total+=len(raw)
                if total>512*1024*1024 or len(files)>=50000:raise RuntimeError('AUDIT_TOTAL_LIMIT')
                files[relative]=hashlib.sha256(raw).hexdigest()
                for code in inspect(raw):findings.append({'path':relative,'code':code})
            except (OSError,ValueError):gaps.append({'path':relative,'code':'UNREADABLE_LINKED_CHANGED_OR_OVER_LIMIT'})
    limits=any(item['code'].endswith('SCAN_LIMIT_REACHED') for item in findings)
    coverage_complete=not gaps and not limits
    return {'scope':'bounded-first-party-source-material-audit','files_scanned':len(files),'bytes_scanned':total,'excluded_directory_names':sorted(EXCLUDED),'root_build_directory_exempted_from_generated_exclusion':True,'findings':findings,'coverage_gaps':gaps,'source_sha256':files,'bounded_coverage_complete':coverage_complete,'no_known_patterns_found':not findings and coverage_complete,'universal_secret_absence_proven':False,'universal_obfuscation_verified':False,'production_ready':False,'live_signing_enabled':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    result=audit(a.source)
    with a.report.open('x') as f:json.dump(result,f,indent=2)
    print(json.dumps({k:result[k] for k in ('scope','files_scanned','bytes_scanned','no_known_patterns_found','universal_secret_absence_proven')}))
    raise SystemExit(1 if result['findings'] or result['coverage_gaps'] else 0)
