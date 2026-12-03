"""Normalize public provider snapshots for offline browsing, never quotes/trading."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
coins_path = ROOT / 'artifacts/apple-preview-public-catalog-20261029.json'
platforms_path = ROOT / 'artifacts/apple-preview-public-platforms-20261029.json'
directory_path = ROOT / 'components/account-authentication-host/wwwroot/data/network-catalog.json'
coins, platforms, directory = [json.loads(p.read_text()) for p in (coins_path, platforms_path, directory_path)]
assert isinstance(coins, list) and isinstance(platforms, list) and coins
networks = {p['id']: {'id': p['id'], 'name': p['name'], 'nativeCoin': p.get('native_coin_id')}
            for p in platforms if p.get('id') and p.get('name')}
for row in directory['networks']:
    key = row.get('platform') or 'directory:' + row['id']
    networks.setdefault(key, {'id': key, 'name': row['name'], 'nativeCoin': None})
normalized = []
for coin in coins:
    assert all(isinstance(coin.get(k), str) for k in ('id', 'name', 'symbol'))
    deployments = coin.get('platforms', {})
    assert isinstance(deployments, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in deployments.items())
    for key in deployments:
        if key:
            networks.setdefault(key, {'id': key, 'name': key, 'nativeCoin': None})
    normalized.append({k: coin[k] for k in ('id', 'name', 'symbol')} | {'platforms': deployments})
result = {'source': 'CoinGecko public coins/list and asset_platforms; bundled GeckoTerminal/CoinGecko network directory',
          'snapshotDate': '2026-10-29', 'networkDirectoryDate': directory['verifiedAt'],
          'live': False, 'coins': sorted(normalized, key=lambda c: (c['name'].casefold(), c['id'])),
          'networks': sorted(networks.values(), key=lambda n: n['name'].casefold())}
target = ROOT / 'components/apple/WalletApp/preview-catalog.json'
raw = json.dumps(result, ensure_ascii=False, separators=(',', ':')).encode()
assert len(raw) < 6 * 1024 * 1024
target.write_bytes(raw)
(target.with_suffix('.provenance.json')).write_text(json.dumps({
    'inputs': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
               for p in (coins_path, platforms_path, directory_path)},
    'coins': len(normalized), 'networks': len(networks), 'sha256': hashlib.sha256(raw).hexdigest(),
    'production_ready': False}, indent=2) + '\n')
print(json.dumps({'coins': len(normalized), 'networks': len(networks), 'bytes': len(raw)}))
