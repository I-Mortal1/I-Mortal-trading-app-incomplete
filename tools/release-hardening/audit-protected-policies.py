#!/usr/bin/env python3
"""Read four exact owned policy files; restore permissions before reading bytes.

Owner-only read is temporarily added if needed; group/other bits never expanded.
No content is printed, executed, or persisted. Findings contain fixed codes only.
"""
import hashlib,importlib.util,json,os,stat
from pathlib import Path
spec=importlib.util.spec_from_file_location('source_audit',Path(__file__).with_name('audit-source-material.py'))
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
NAMES=('broker-policy-v1.conf','broker-policy-v1.conf.sha256','request-contract-v1.conf','request-contract-v1.conf.sha256')

def read_owned(path):
    path=Path(path);before=path.lstat();mode=stat.S_IMODE(before.st_mode);fd=None;changed=False
    if path.resolve()!=path or path.name not in NAMES or not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid!=os.geteuid() or before.st_size>1024*1024:raise ValueError('EXACT_OWNED_REGULAR_POLICY_REQUIRED')
    identity=(before.st_dev,before.st_ino)
    try:
        if not mode & stat.S_IRUSR:
            os.chmod(path,mode|stat.S_IRUSR,follow_symlinks=False);changed=True
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        opened=os.fstat(fd)
        if (opened.st_dev,opened.st_ino)!=identity:raise ValueError('POLICY_CHANGED')
        if changed:
            os.fchmod(fd,mode);changed=False
        # Restore immediately; only the existing descriptor is used for reading.
        if stat.S_IMODE(os.fstat(fd).st_mode)!=mode:raise ValueError('POLICY_MODE_NOT_RESTORED')
        with os.fdopen(os.dup(fd),'rb') as stream:data=stream.read(1024*1024+1)
        after=os.fstat(fd);current=path.lstat()
        if (after.st_size,after.st_mtime_ns)!=(before.st_size,before.st_mtime_ns) or len(data)!=before.st_size or (current.st_dev,current.st_ino)!=identity or stat.S_IMODE(current.st_mode)!=mode:raise ValueError('POLICY_CHANGED')
        return data,{'original_mode':oct(mode),'restored_mode':oct(stat.S_IMODE(current.st_mode)),'owner_read_temporarily_added':not bool(mode & stat.S_IRUSR),'permissions_restored_before_content_read':True}
    finally:
        if changed:
            if fd is not None and (os.fstat(fd).st_dev,os.fstat(fd).st_ino)==identity:os.fchmod(fd,mode)
            elif (path.lstat().st_dev,path.lstat().st_ino)==identity:os.chmod(path,mode,follow_symlinks=False)
            else:raise RuntimeError('POLICY_PERMISSION_RESTORATION_UNCERTAIN')
        if fd is not None:os.close(fd)

def review(root):
    import re
    rows=[];data={}
    for name in NAMES:
        raw,metadata=read_owned(root/name);data[name]=raw
        rows.append({'path':name,**metadata,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'findings':audit.inspect(raw)})
    for row in rows:
        if row['path'].endswith('.sha256'):continue
        pins=re.findall(rb'(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])',data[row['path']+'.sha256'])
        row['sha256_sidecar_matches']=len(pins)==1 and pins[0].decode().lower()==row['sha256']
    return {'scope':'exact-owned-policy-read-and-pattern-audit-not-attestation','files':rows,'contents_printed_or_saved':False,'universal_secret_absence_proven':False,'production_ready':False,'live_signing_enabled':False}

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    result=review(Path(__file__).resolve().parents[2])
    with a.report.open('x') as f:json.dump(result,f,indent=2)
    print(json.dumps({'policies_scanned':len(result['files']),'findings':sum(len(x['findings']) for x in result['files']),'permissions_restored':all(x['original_mode']==x['restored_mode'] for x in result['files'])}))
