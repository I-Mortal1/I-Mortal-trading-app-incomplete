#!/usr/bin/env python3
"""Read-only source inventory/triage. No network, secret-file reads or activation.

Pattern hits identify review surfaces, NOT proven vulnerabilities or enforcement.
The report deliberately never prints source lines, credentials or environment values.
"""
import argparse
import datetime
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
SKIP={'node_modules','bin','obj','target','__pycache__','.git','.local','publication','read-only-probes','artifacts','security-evidence'}
EXT={'.cs','.mjs','.js','.py','.go','.swift','.kt','.rs','.sol','.sql','.sh','.ps1','.csproj','.conf','.css','.html','.c','.h','.cc','.cpp','.hpp','.java','.ts','.tsx','.jsx','.xml','.toml','.yaml','.yml','.props','.targets','.gradle','.kts','.xcconfig','.entitlements','.plist'}
PATTERNS={
 'network':r'\bfetch\s*\(|\bHttpClient\b|\bSendAsync\s*\(|\bWebSocket\b|\bhttps?\.request\b|\bhttp\.(?:NewRequest(?:WithContext)?|Get|Post)\s*\(',
 'process':r'\bspawn(?:Sync)?\s*\(|\bexecFile(?:Sync)?\s*\(|ProcessStartInfo|subprocess\.',
 'persistence':r'DatabaseSync|sqlite3\.connect|File\.Write|writeFile|localStorage|sessionStorage',
 'signing-or-submission':r'createOrder\s*\(|submitThroughWallet|sendRawTransaction|broadcastTransaction|\.sign\s*\(',
 'root-or-tee-boundary':r'IMortalSecurityUmbrellaRoot|IAuthorizationLifecycle|AzureSnpTokenVerifier|CustodyService|PrivateRecordCodec',
 'http-entry':r'Map(?:Get|Post|Put|Delete|Group)\s*\(|createServer\s*\(|\.listen\s*\('
}

def first_party_files(directory):
    # Prune before descending: rglob followed by filtering still traverses every
    # dependency/build directory and can stall on mounted Windows filesystems.
    for parent,dirs,files in os.walk(directory,followlinks=False):
        dirs[:]=sorted(name for name in dirs if name not in SKIP and not (Path(parent)/name).is_symlink())
        for name in sorted(files):
            yield Path(parent)/name

def inventory():
    entries=[];excluded=[]
    for top in ['src','components','scripts','deployment','security-spec','security-review','tools','build','tests']:
        for p in first_party_files(ROOT/top):
            rel=p.relative_to(ROOT)
            if any(part in SKIP for part in rel.parts) or not p.is_file() or p.is_symlink():continue
            public_json={'package.json','package-lock.json','exchange-catalog.json','native-execution-policy.json','wallet-deployment-template.json','config.example.json','custody.example.json','azuredeploy.json','parameters.example.json','privacy-policy.json','database-connection.example.json','tee-readiness.json','policy.json','deployment-template.json','coverage.json','provider-requirements.json','inclusive-trade-fee-plan.json'}
            public_locks={'requirements.txt','requirements-linux-py313.lock','Cargo.lock','packages.lock.json','go.mod','go.sum'}
            if p.suffix not in EXT and p.name not in public_locks and not (p.suffix=='.json' and p.name in public_json):continue
            if any(term in p.name.lower() for term in ['appsettings','private','operator-settings','credential']):
                # Source modules named private_records/credential providers are
                # code, not credentials. Config/binary secret files remain excluded.
                if p.suffix not in {'.py','.cs','.mjs','.js','.swift','.kt'}:
                    excluded.append({'path':str(rel),'reason':'private-or-operator-configuration-not-read'});continue
            try:
                raw=p.read_bytes();text=raw.decode('utf-8',errors='replace')
            except OSError:
                excluded.append({'path':str(rel),'reason':'read-access-unavailable'});continue
            hits={name:[i for i,line in enumerate(text.splitlines(),1) if re.search(pattern,line)] for name,pattern in PATTERNS.items()}
            entries.append({'path':str(rel),'sha256':hashlib.sha256(raw).hexdigest(),'lines':len(text.splitlines()),'testOrFixture':any('test' in x.lower() or 'fixture' in x.lower() for x in rel.parts),'surfaces':{k:v for k,v in hits.items() if v}})
    return entries,excluded

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path);args=parser.parse_args()
    entries,excluded=inventory();readiness=json.loads((ROOT/'security-review/tee-readiness.json').read_text())
    missing=[path for c in readiness['components'] for path in c['evidence'] if not (ROOT/path).exists()]
    report={'assessmentDate':datetime.datetime.now(datetime.timezone.utc).date().isoformat(),'method':'Source inventory and pattern triage plus manually reviewed critical paths. Not a line-by-line/formal/penetration audit.','productionReady':False,'wholeProjectTeeEnforced':False,'indexedFiles':len(entries),'indexedLines':sum(e['lines'] for e in entries),'firstPartySourceRoots':['src','components','scripts','deployment','security-spec','security-review','tools','build','tests'],'surfaceFileCounts':dict(Counter(k for e in entries for k in e['surfaces'])),'missingEvidencePaths':missing,'readiness':readiness,'excluded':excluded,'inventory':entries}
    if args.output:
        output=args.output.resolve()
        if not output.is_relative_to(ROOT/'artifacts'):raise SystemExit('Output must be within workspace artifacts.')
        output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('assessmentDate','productionReady','wholeProjectTeeEnforced','indexedFiles','indexedLines','surfaceFileCounts','missingEvidencePaths')},indent=2))
    raise SystemExit(2)
