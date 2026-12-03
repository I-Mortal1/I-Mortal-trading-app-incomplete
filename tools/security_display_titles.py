"""Presentation-only security titles; signed/hashed contract bytes stay intact."""
import hashlib,json,re
from pathlib import Path
import xml.etree.ElementTree as ET
EXISTING_CLIENT_TITLES=frozenset(('I-Mortal','I-MortalWallet · UI preview',
    'I-Mortal Device Test','I-Mortal · Account access','I-MortalWallet'))

def title_allowed(title):
    # Exact existing package titles are retained until coordinated client rebuilds.
    # New display titles use only the current canonical project spelling.
    return title.startswith('I_Mortal') or title in EXISTING_CLIENT_TITLES

def documents(root):
    folder=root/'security-spec'
    if folder.resolve()!=folder:raise ValueError('CANONICAL_SPEC_DIRECTORY_REQUIRED')
    result=[]
    for path in sorted(folder.glob('*.conf')):
        if any(token in path.name.lower() for token in ('.invalid','.tmp','.before','.corrected')):continue
        if path.resolve()!=path or not path.is_file() or path.stat().st_nlink!=1:raise ValueError('REGULAR_SPEC_REQUIRED')
        raw=path.read_bytes();text=raw.decode('utf-8-sig')
        match=re.search(r'(?m)^(?:contract|protocol_version|protocol)=([A-Z][A-Z0-9_./-]+)\r?$',text)
        if not match:continue
        words=re.sub(r'(?i)^i[_-]mortal[_-]','',path.stem).replace('_','-').split('-')
        abbreviations={'tpm','nv','kek','hsm','tee','sql','cng','api','usb','id','tls','sha256'}
        title='I_Mortal '+' '.join(word.upper() if word in abbreviations else word.capitalize() for word in words)
        result.append(dict(display_title=title,file=path.relative_to(root).as_posix(),protocol_identifier=match[1],source_sha256=hashlib.sha256(raw).hexdigest()))
    return dict(project_title='I_Mortal',scope='display-titles-only-not-contract-migration-or-runtime-acceptance',contracts=result)

def rendered(index):
    rows=['# I_Mortal Security Contracts','','The titles below are presentation labels. Underlying protocol identifiers, key references and hashed contract files remain unchanged for compatibility.','','| I_Mortal title | Contract file |','|---|---|']
    for row in index['contracts']:
        name=Path(row['file']).name
        rows.append('| '+row['display_title']+' | ['+name+']('+name+') |')
    return ('\n'.join(rows)+'\n').encode('utf-8')

def outputs(root):
    index=documents(root)
    return {'security-spec/display-titles.json':(json.dumps(index,indent=2,ensure_ascii=False)+'\n').encode('utf-8'),
            'security-spec/README.md':rendered(index)}

def client_labels(root):
    files={'windows':'components/windows-device-host/Program.cs','linux':'components/linux-device-host/host.py',
           'ios':'components/apple/WalletApp/IMortalWalletApp.swift','macos':'components/apple/WalletApp/IMortalWalletApp.swift'}
    patterns={'windows':r'Title\s*=\s*"([^"]+)"','linux':r"title='([^']+)'",'ios':r'WindowGroup\("([^"]+)"','macos':r'WindowGroup\("([^"]+)"'}
    result={}
    for platform,path in files.items():
        matches=re.findall(patterns[platform],(root/path).read_text(encoding='utf-8-sig'))
        if not matches or any(not title_allowed(title) for title in matches):raise ValueError('PROJECT_WINDOW_BRAND_MISMATCH')
        result[platform]=matches
    android=ET.parse(root/'components/android/device-test/src/main/AndroidManifest.xml').getroot().find('application')
    title=android.attrib['{http://schemas.android.com/apk/res/android}label']
    if not title_allowed(title):raise ValueError('ANDROID_DISPLAY_BRAND_MISMATCH')
    result['android']=[title]
    web=re.findall(r'<title>([^<]+)</title>',(root/'components/account-authentication-host/wwwroot/index.html').read_text(encoding='utf-8-sig'))
    extension=json.loads((root/'components/browser-extension/manifest.json').read_text(encoding='utf-8-sig'))
    browser=web+[extension['name'],extension['action']['default_title']]
    if not web or any(not title_allowed(title) for title in browser):raise ValueError('BROWSER_DISPLAY_BRAND_MISMATCH')
    result['browser']=browser
    return result

if __name__=='__main__':
    root=Path(__file__).resolve().parents[1]
    for name,expected in outputs(root).items():
        if (root/name).read_bytes()!=expected:raise SystemExit('PROJECT_DISPLAY_TITLES_STALE')
    labels=client_labels(root)
    print(json.dumps(dict(scope='source-display-labels-only-not-device-acceptance',
        project_title='I_Mortal',contract_titles=len(documents(root)['contracts']),
        checked_platforms=list(labels),protocol_or_key_identifiers_changed=False,
        production_ready=False,live_signing_enabled=False)))

