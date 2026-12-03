"""Export only reviewed public UI assets. Never package .local/config/credentials."""
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
from pathlib import Path
import argparse,hashlib,json,re,shutil,subprocess,zipfile
ROOT=Path(__file__).resolve().parents[2]
PUBLIC=ROOT/'components/account-authentication-host/wwwroot'
SEED=Path(__file__).resolve().parent/'public'
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',type=Path,default=ROOT/'artifacts/connected-demo-2026-10-21')
parser.add_argument('--archive',type=Path)
args=parser.parse_args()
OUT=args.output.absolute()
if OUT.resolve()!=OUT or not OUT.is_relative_to(ROOT/'artifacts'):raise SystemExit('Fresh canonical artifact output required')
archive=args.archive.absolute() if args.archive else OUT.with_suffix('.zip')
if archive.resolve()!=archive or not archive.is_relative_to(ROOT/'artifacts') or archive.is_relative_to(OUT):raise SystemExit('Separate canonical artifact archive required')
if archive.exists():raise SystemExit('Archive already exists')
DIST=OUT/'dist'
ALLOWED={'.js','.mjs','.css','.html','.json','.svg','.png','.jpg','.jpeg','.webp','.woff','.woff2','.ttf','.mp4'}
JSON_FILES={'ui-assets.json','exchange-catalog.json','inference-providers.json'}

def copy_file(source,target):
    if source.is_symlink():raise SystemExit('Symlink in export input')
    target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,target)

if OUT.exists():raise SystemExit('Export destination already exists; do not overwrite a review artifact.')
DIST.mkdir(parents=True)
(OUT/'EXPORT_INCOMPLETE_NO_ARCHIVE.txt').write_text('Unapproved staging; no archive until transformation completes.\n')
for source in PUBLIC.iterdir():
    if source.is_file() and source.suffix in ALLOWED and (source.suffix!='.json' or source.name in JSON_FILES):
        copy_file(source,DIST/source.name)
for folder in ('images','vendor'):
    for source in (PUBLIC/folder).rglob('*'):
        if source.is_file() and source.suffix.lower() in ALLOWED:
            copy_file(source,DIST/source.relative_to(PUBLIC))
for source in SEED.rglob('*'):
    if source.is_file():copy_file(source,DIST/source.relative_to(SEED))
# Demo-only explicit mounting of the real recovery view, without its production
# auto-bootstrap. Never copy simulated native providers into the production host.
recovery_view=(PUBLIC/'account-recovery.js').read_text()
bootstrap="if (typeof document !== 'undefined') mountAccountRecovery();\n"
if not recovery_view.endswith(bootstrap):raise SystemExit('Unexpected recovery bootstrap; no review adapter emitted.')
(DIST/'demo-recovery-view.mjs').write_text(recovery_view[:-len(bootstrap)])
# Connected review flow uses the real small MP4; the source AVI is excluded.
account=(PUBLIC/'index.html').read_text()
account=account.replace('<div id="notice"', '<a class="demo-wallet-entry" href="/wallet.html?preview=1">Open demo wallet · no sign-in required →</a><div id="notice"',1)
account=account.replace('</head>', '<style>.demo-wallet-entry{display:block;margin:20px 0;padding:14px;border-radius:12px;background:#a9cce54d;color:var(--text);text-align:center;text-decoration:none;font:inherit}</style></head>')
(DIST/'account-access.html').write_text(account)
for name in ('wallet.html','performance.html','account-access.html'):
    p=DIST/name;s=p.read_text().replace('<head>','<head><script src="/demo-bootstrap.js?v=20261021"></script>',1)
    if name!='account-access.html':s=s.replace('</body>','<script type="module" src="/demo-populate.js?v=20261021"></script></body>')
    else:s=s.replace('<body class="intro-playing">','<body class="intro-playing"><p role="note" style="text-align:center">UI review only · no registration, key creation or recovery service is connected. Do not enter real credentials.</p>',1)
    p.write_text(s)
readme='''I-Mortal interactive wallet and account-access UI review — 2026-10-21
Extract the ZIP, then run from its extracted directory:
  python3 -m http.server 8080 --bind 127.0.0.1 --directory dist
Open http://localhost:8080/ . The intro plays before Sign in / Create account. Click Open demo wallet to
continue without credentials. The header also switches Wallet / Sign in & recovery.
A static hosting provider can serve dist/ at the site root for sharing.
Opening index.html directly as file:// does not support this module-based app.

All holdings, charts and trading activity are fictional/saved demonstration data.
Recovery screens are included. Verification, QR approval, wallet recovery, trading,
account creation and real signing are not connected. Do not enter real credentials
or send funds to illustrative addresses. No cloud credential belongs in this ZIP.
This export updates files only; it does not publish a new external website URL.
'''
(OUT/'README.txt').write_text(readme)
# Transform ALL exported first-party JS, including demo-only bootstrap modules,
# before hashing/zipping. Failure stops here; no readable fallback ZIP is emitted.
stage=OUT/'transformed-stage'
try:
    subprocess.run(['node',str(ROOT/'tools/release-hardening/harden-web.mjs'),
                    '--source',str(DIST),'--output',str(stage)],check=True,timeout=240)
except (subprocess.SubprocessError,OSError):
    raise SystemExit('DEMO_OBFUSCATION_FAILED_NO_ARCHIVE') from None
shutil.rmtree(DIST)
(stage/'wwwroot').rename(DIST)
(stage/'hardening-inventory.json').rename(OUT/'web-hardening-inventory.json')
stage.rmdir()
(OUT/'EXPORT_INCOMPLETE_NO_ARCHIVE.txt').unlink()
files={p.relative_to(OUT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in OUT.rglob('*') if p.is_file()}
(OUT/'export-manifest.json').write_text(json.dumps({'demo_only':True,'live_recovery_enabled':False,'offline_javascript_obfuscation_applied':True,'release_approved':False,'files':files},indent=2)+'\n')
if archive.exists():raise SystemExit('Archive already exists')
with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
    for p in sorted(OUT.rglob('*')):
        if p.is_file():z.write(p,p.relative_to(OUT).as_posix())
print(json.dumps({'archive':str(archive),'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'bytes':archive.stat().st_size,'public_files':len(files)},indent=2))
