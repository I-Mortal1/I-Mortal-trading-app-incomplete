#!/usr/bin/env python3
"""I_Mortal bounded APK output auditor; never installs or signs an artifact."""
import argparse,hashlib,importlib.util,json,os,stat,sys,tempfile
from pathlib import Path

spec=importlib.util.spec_from_file_location('android_archive_guard',Path(__file__).with_name('android_archive.py'))
guard=importlib.util.module_from_spec(spec);spec.loader.exec_module(guard)

PRIVATE_AUDIT_COMPONENTS = guard.FORBIDDEN | {'protected security','private-review','credentials','secrets'}


def require_public_path(path):
    guard.material.assert_local_public_audit_path(path, PRIVATE_AUDIT_COMPONENTS)


def require_unlinked_parents(path):
    guard.material.assert_unlinked_audit_parents(path)


def require_unlinked_path(path):
    require_unlinked_parents(path)
    try:
        info=path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:
        raise ValueError('UNLINKED_INPUT_REQUIRED')


def read_apk(path):
    """I_Mortal bounded operator snapshot, never an app/model file-read port."""
    return _read_snapshot(path,64*1024*1024)


def _read_snapshot(path,limit,expected_file=None):
    def valid(row):
        return (stat.S_ISREG(row.st_mode) and row.st_nlink==1
            and not getattr(row,'st_file_attributes',0)&0x400
            and 0<row.st_size<=limit)
    def identity(row):
        # Windows named/descriptor st_ctime values need not have identical
        # semantics. Compare explicit birth time across APIs, and independently
        # require each API's own ctime to stay stable throughout this snapshot.
        stamp=row.st_ctime_ns
        if sys.platform=='win32':
            stamp=getattr(row,'st_birthtime_ns',None)
            if type(stamp)is not int:raise ValueError('WINDOWS_CREATION_TIME_METADATA_REQUIRED')
        return (row.st_dev,row.st_ino,row.st_mode,row.st_nlink,row.st_size,row.st_mtime_ns,stamp)
    require_public_path(path)
    require_unlinked_parents(path)
    named=path.lstat()
    if expected_file is not None and (named.st_dev,named.st_ino)!=expected_file:
        raise ValueError('ANDROID_STAGED_REPORT_CHANGED')
    if not valid(named) or path.resolve()!=path:raise ValueError('BOUNDED_REGULAR_APK_REQUIRED')
    flags=(os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)
        |getattr(os,'O_NONBLOCK',0)|getattr(os,'O_CLOEXEC',0))
    fd=os.open(path,flags)
    try:
        before=os.fstat(fd)
        if not valid(before)or identity(named)!=identity(before):raise ValueError('APK_OUTPUT_CHANGED')
        with os.fdopen(os.dup(fd),'rb')as stream:raw=stream.read(before.st_size+1)
        after=os.fstat(fd)
        current=path.lstat()
        if (not valid(after)or not valid(current)or identity(before)!=identity(after)
                or identity(after)!=identity(current)or before.st_ctime_ns!=after.st_ctime_ns
                or named.st_ctime_ns!=current.st_ctime_ns
                or len(raw)!=before.st_size or path.resolve()!=path):
            raise ValueError('APK_OUTPUT_CHANGED')
        return raw
    finally:os.close(fd)

def apk_inventory(directory):
    require_public_path(directory)
    require_unlinked_path(directory)
    if directory.resolve()!=directory or not directory.is_dir():raise ValueError('CANONICAL_PATHS_REQUIRED')
    entries=[]
    def enumeration_error(error):
        raise ValueError('APK_OUTPUT_ENUMERATION_FAILED') from error
    for folder,subdirectories,files in os.walk(directory,onerror=enumeration_error,followlinks=False):
        for name in (*subdirectories,*files):
            path=Path(folder)/name
            if len(entries)>=4096:raise ValueError('APK_OUTPUT_BOUNDS_OR_LINK')
            require_public_path(path)
            require_unlinked_path(path)
            entries.append(path)
    apks=sorted(p for p in entries if p.suffix.lower()=='.apk')
    if not apks:raise ValueError('APK_OUTPUT_REQUIRED')
    return apks

def directory_identity(path):
    require_public_path(path)
    require_unlinked_path(path)
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('ANDROID_AUDIT_DIRECTORY_REQUIRED')
    return info.st_dev,info.st_ino


def report_directory_identity(path):
    require_public_path(path)
    require_unlinked_path(path)
    return directory_identity(path.parent)


def write_json_report(path,report,*,expected_parent=None):
    parent_identity=report_directory_identity(path)
    if expected_parent is not None and parent_identity!=expected_parent:
        raise ValueError('ANDROID_REPORT_DIRECTORY_CHANGED')
    raw=(json.dumps(report,indent=2)+'\n').encode('utf-8')
    pending=None;pending_identity=None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent,prefix='.android-report-',delete=False) as output:
            pending=Path(output.name)
            opened=os.fstat(output.fileno())
            pending_identity=(opened.st_dev,opened.st_ino)
            if output.write(raw)!=len(raw):raise OSError('INCOMPLETE_ANDROID_REPORT_WRITE')
        require_unlinked_path(path)
        current=path.parent.lstat()
        if (current.st_dev,current.st_ino)!=parent_identity:
            raise ValueError('ANDROID_REPORT_DIRECTORY_CHANGED')
        staged=pending.lstat()
        if (not stat.S_ISREG(staged.st_mode) or getattr(staged,'st_file_attributes',0)&0x400
                or (staged.st_dev,staged.st_ino)!=pending_identity or staged.st_size!=len(raw)
                or staged.st_nlink!=1):
            raise ValueError('ANDROID_STAGED_REPORT_CHANGED')
        if _read_snapshot(pending,len(raw),expected_file=pending_identity)!=raw:
            raise ValueError('ANDROID_STAGED_REPORT_CHANGED')
        os.link(pending,path)
    finally:
        if pending_identity is not None:
            try:
                require_unlinked_parents(pending)
                current=pending.lstat()
                if (current.st_dev,current.st_ino)==pending_identity:
                    pending.unlink()
            except (OSError,ValueError):
                # Cleanup is best effort and must preserve the publication outcome.
                pass


def audit(directory,reports):
    directory=Path(directory).absolute();reports=Path(reports).absolute()
    require_public_path(directory)
    require_public_path(reports)
    require_unlinked_path(directory)
    require_unlinked_path(reports)
    if directory.resolve()!=directory or reports.resolve()!=reports:raise ValueError('CANONICAL_PATHS_REQUIRED')
    if directory==reports or directory in reports.parents or reports in directory.parents:raise ValueError('SEPARATE_REPORTS_REQUIRED')
    if not directory.is_dir() or not reports.is_dir() or any(reports.iterdir()):raise ValueError('APK_OUTPUT_AND_EMPTY_REPORT_DIRECTORY_REQUIRED')
    report_parent=report_directory_identity(reports/'completed.json')
    input_root=directory_identity(directory)

    def current_inventory():
        if directory_identity(directory)!=input_root:
            raise ValueError('APK_OUTPUT_SET_CHANGED')
        return apk_inventory(directory)

    apks=current_inventory()
    result=[]
    for index,path in enumerate(apks):
        raw=read_apk(path)
        row=guard.inspect_apk(raw)
        report=reports/(str(index)+'.json')
        write_json_report(report,row,expected_parent=report_parent)
        result.append({'apk_sha256':row['apk_sha256'],'files_checked':row['files_checked']})
    # I_Mortal: later split scans must not hide mutations of earlier APKs or
    # added/removed splits. No completion marker until the whole set is rechecked.
    if current_inventory()!=apks:raise ValueError('APK_OUTPUT_SET_CHANGED')
    for path,row in zip(apks,result):
        if hashlib.sha256(read_apk(path)).hexdigest()!=row['apk_sha256']:raise ValueError('APK_OUTPUT_CHANGED')
    if current_inventory()!=apks:raise ValueError('APK_OUTPUT_SET_CHANGED')
    # A failure in any split never writes this batch-completion record.
    summary={'scope':'all-built-apks-content-check-only','apks':result,'all_apks_checked':True,'production_ready':False,'live_signing_enabled':False}
    write_json_report(reports/'completed.json',summary,expected_parent=report_parent)
    return summary

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--apk-directory',type=Path,required=True);parser.add_argument('--report-directory',type=Path,required=True);args=parser.parse_args()
    try:
        result=audit(args.apk_directory,args.report_directory)
        print(json.dumps({'all_apks_checked':True,'apk_count':len(result['apks']),'production_ready':False}))
    except ValueError as error:raise SystemExit(str(error)) from None
    except Exception:raise SystemExit('ANDROID_BUILD_OUTPUT_AUDIT_FAILED') from None
