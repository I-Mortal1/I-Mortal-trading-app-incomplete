"""Bundle provider network logos locally; never load remote images in the app."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import urllib.request
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / 'components/account-authentication-host/wwwroot'
TARGET = ROOT / 'components/apple/WalletApp/preview-catalog.json'
directory = json.loads((PUBLIC / 'data/network-catalog.json').read_text(encoding='utf-8'))
platforms = json.loads((ROOT / 'artifacts/apple-preview-public-platforms-20261029.json').read_text(encoding='utf-8'))
catalog = json.loads(TARGET.read_text(encoding='utf-8'))
local = {r.get('platform') or 'directory:' + r['id']: r['local'] for r in directory['networks'] if r.get('local')}
providers = {r['id']: r.get('image', {}).get('small') for r in platforms}
folder = PUBLIC / 'images/networks'
native_path = ROOT / 'artifacts/apple-preview-network-native-icons-20261029.json'
prior_path = ROOT / 'artifacts/apple-preview-network-icons-20261029.json'
native_fallback = {}
if native_path.is_file() and prior_path.is_file():
    assets = {n['id']: n.get('image') for n in json.loads(native_path.read_text(encoding='utf-8'))}
    missing = {n['id'] for n in json.loads(prior_path.read_text(encoding='utf-8'))['missing_logos']}
    for network in catalog['networks']:
        if network['id'] in missing and assets.get(network.get('nativeCoin')):
            native_fallback[network['id']] = assets[network['nativeCoin']]
    providers.update(native_fallback)


def logo(network):
    key = network['id']
    if key in local and (folder / local[key]).is_file():
        return key, local[key], None
    url = providers.get(key)
    if not url:
        return key, None, 'No provider logo supplied'
    parsed = urlparse(url)
    if parsed.scheme != 'https' or parsed.hostname not in {'coin-images.coingecko.com', 'assets.coingecko.com'}:
        return key, None, 'Unreviewed logo host'
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'I-Mortal-preview-assets/1.0'}), timeout=20) as response:
            if urlparse(response.url).hostname != parsed.hostname:
                raise ValueError('Redirected logo host')
            raw = response.read(1024 * 1024 + 1)
        if not raw or len(raw) > 1024 * 1024:
            raise ValueError('Logo size limit')
        ext = 'png' if raw.startswith(b'\x89PNG\r\n\x1a\n') else 'jpg' if raw.startswith(b'\xff\xd8\xff') else None
        if not ext:
            raise ValueError('Unsupported logo format')
        name = 'preview-' + hashlib.sha256(key.encode()).hexdigest()[:20] + '.' + ext
        path = folder / name
        if path.exists() and path.read_bytes() != raw:
            raise ValueError('Existing logo changed')
        path.write_bytes(raw)
        return key, name, None
    except Exception as error:
        return key, None, type(error).__name__

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    results = list(pool.map(logo, catalog['networks']))
mapping = {key: name for key, name, error in results if name}
for network in catalog['networks']:
    if network['id'] in mapping:
        network['logo'] = '/images/networks/' + mapping[network['id']]
        if network['id'] in native_fallback:
            network['logoKind'] = 'native-asset'
raw = json.dumps(catalog, ensure_ascii=False, separators=(',', ':')).encode()
TARGET.write_bytes(raw)
report = {'network_count': len(results), 'bundled_logos': len(mapping),
          'missing_logos': [{'id': key, 'reason': error} for key, name, error in results if not name],
          'catalog_sha256': hashlib.sha256(raw).hexdigest(), 'production_ready': False}
(ROOT / 'artifacts/apple-preview-network-icons-20261029.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
print(json.dumps({'networks': len(results), 'bundled_logos': len(mapping), 'missing_logos': len(results)-len(mapping)}))
