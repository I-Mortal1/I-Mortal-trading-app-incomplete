"""Linux project-process metadata audit; reports only PIDs/codes, never values.

No process memory reads, key extraction, environment dumps or activation. Snapshot
coverage is limited to readable /proc metadata of processes matching project cwd
or command arguments. This is not proof that secrets never existed in memory.
"""
import argparse,importlib.util,json,os
from pathlib import Path

def load_scanner():
    spec=importlib.util.spec_from_file_location('runtime_source_audit',Path(__file__).with_name('audit-source-material.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module.inspect

def audit(root,proc=Path('/proc'),inspect=None):
    root=str(Path(root).resolve(strict=True));inspect=inspect or load_scanner()
    rows=[];unclassified=0
    for path in sorted(proc.iterdir()):
        if not path.name.isdecimal():continue
        try:
            raw=(path/'cmdline').read_bytes()
            if len(raw)>1024*1024:raise ValueError()
            try:cwd=os.readlink(path/'cwd')
            except OSError:cwd=''
            if not (cwd==root or cwd.startswith(root+'/') or root.encode() in raw):continue
            findings=[{'surface':'arguments','code':c} for c in inspect(raw)]
            gaps=[]
            try:
                env=(path/'environ').read_bytes()
                if len(env)>1024*1024:raise ValueError()
                # Keep variable names/values private as well as suspected keys.
                findings += [{'surface':'environment','code':c} for c in inspect(env)]
            except (OSError,ValueError):gaps.append('ENVIRONMENT_UNREADABLE_OR_OVER_LIMIT')
            try:
                limits=(path/'limits').read_text()
                core=next(line for line in limits.splitlines() if line.startswith('Max core file size'))
                if core.split()[4]!='0':gaps.append('CORE_DUMP_SOFT_LIMIT_NOT_ZERO')
            except (OSError,ValueError,StopIteration,IndexError):gaps.append('CORE_LIMIT_UNVERIFIED')
            rows.append({'pid':int(path.name),'findings':findings,'gaps':gaps})
        except (OSError,ValueError):unclassified+=1
    return dict(scope='readable-linux-project-process-metadata-snapshot',processes=rows,
        unreadable_or_racing_processes_not_classified=unclassified,
        private_values_recorded=False,process_memory_inspected=False,
        universal_secret_absence_proven=False,production_ready=False,live_signing_enabled=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    value=audit(a.source)
    with a.report.open('x') as output:json.dump(value,output,indent=2)
    print(json.dumps({'processes_scanned':len(value['processes']),'finding_count':sum(len(r['findings']) for r in value['processes']),'values_recorded':False}))
