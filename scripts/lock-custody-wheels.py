#!/usr/bin/env python3
"""Inspect already downloaded wheels without executing/installing their code.

Verify exact file SHA-256 against official PyPI release metadata, then emit a
platform-specific hash lock and review inventory. No signing or activation.
"""
import argparse
import email
import hashlib
import json
from pathlib import Path
import re
import urllib.request
import zipfile

ROOT=Path(__file__).resolve().parents[1]

def inspect(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>100_000_000:raise ValueError('Invalid wheel file')
    with zipfile.ZipFile(path) as archive:
        entries=[n for n in archive.namelist() if re.fullmatch(r'[^/]+\.dist-info/METADATA',n)]
        if len(entries)!=1 or archive.getinfo(entries[0]).file_size>2_000_000:raise ValueError('Invalid wheel metadata')
        metadata=email.message_from_bytes(archive.read(entries[0]))
    name=metadata['Name'];version=metadata['Version']
    if not name or not version or not re.fullmatch(r'[A-Za-z0-9._-]+',name) or not re.fullmatch(r'[A-Za-z0-9.+-]+',version):raise ValueError('Invalid wheel identity')
    with path.open('rb') as source:checksum=hashlib.file_digest(source,'sha256').hexdigest()
    endpoint=f'https://pypi.org/pypi/{name}/{version}/json'
    # Strictly fixed public metadata authority; never follow arbitrary redirects.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args):return None
    request=urllib.request.Request(endpoint,headers={'User-Agent':'IMortal-DependencyReview/1.0'})
    with urllib.request.build_opener(NoRedirect()).open(request,timeout=15) as response:
        raw=response.read(4_000_001)
    if len(raw)>4_000_000:raise ValueError('Metadata response too large')
    release=json.loads(raw)
    if release.get('vulnerabilities'):raise ValueError('PyPI reports release advisories; review/update required')
    matches=[item for item in release['urls'] if item['filename']==path.name and item['packagetype']=='bdist_wheel']
    if len(matches)!=1 or matches[0]['digests']['sha256']!=checksum or matches[0].get('yanked'):raise ValueError('Wheel does not match current official non-yanked release metadata')
    return {'name':name,'version':version,'filename':path.name,'sha256':checksum,'metadataAuthority':endpoint,'pypiReportedAdvisories':release.get('vulnerabilities',[]),'requiresDist':metadata.get_all('Requires-Dist',[]),'licenseExpression':metadata.get('License-Expression'),'license':metadata.get('License'),'licenseFiles':metadata.get_all('License-File',[])}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--wheels',type=Path,required=True);args=parser.parse_args()
    paths=sorted(args.wheels.glob('*.whl'))
    if not paths:raise SystemExit('No wheels to review.')
    rows=sorted((inspect(p) for p in paths),key=lambda r:r['name'].lower())
    if len({r['name'].lower().replace('_','-') for r in rows})!=len(rows):raise SystemExit('Duplicate distributions.')
    target=ROOT/'components/tee-wallet-custody/requirements-linux-py313.lock'
    text='# Linux x86_64 CPython 3.13 wheels only; hash verified against PyPI.\n# Not a production approval, vendor HSM module pin, or cross-platform lock.\n'
    text+=''.join(f"{r['name']}=={r['version']} --hash=sha256:{r['sha256']}\n" for r in rows)
    report={'profile':'linux-x86_64-cpython-3.13','productionApproved':False,'hardwareAcceptancePerformed':False,'installationPerformed':False,'packages':rows}
    # Write only after every wheel has passed all metadata checks.
    target.write_text(text)
    destination=ROOT/'artifacts/security-completion-2026-10-16/custody-dependency-inventory.json'
    destination.parent.mkdir(parents=True,exist_ok=True);destination.write_text(json.dumps(report,indent=2)+'\n')
    print(f'Locked {len(rows)} verified wheels; nothing installed or activated.')
if __name__=='__main__':main()
