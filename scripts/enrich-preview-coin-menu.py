"""Bind saved public market metadata/artwork to exact catalog IDs; no credentials.

Preserves all catalog entries and network memberships. Missing provider data is
reported, not synthesized. Downloads only bounded provider raster images.
"""
import argparse
import concurrent.futures
import hashlib
import json
import math
from pathlib import Path
import urllib.request
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / 'components/apple/WalletApp/preview-catalog.json'
PUBLIC = ROOT / 'components/account-authentication-host/wwwroot'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def number(value):
    return value if type(value) in (int, float) and math.isfinite(value) else None


def artwork(row):
    url = row.get('image', '')
    parsed = urlparse(url)
    if parsed.scheme != 'https' or parsed.hostname not in {'coin-images.coingecko.com', 'assets.coingecko.com'} or parsed.port not in (None, 443) or parsed.username or parsed.password:
        return row['id'], None, 'No approved provider image URL'
    try:
        # Same provider artwork, smaller provider-supported raster variant.
        url = url.replace('/large/', '/small/')
        request = urllib.request.Request(url, headers={'User-Agent': 'I-Mortal-public-catalog-review/1.0'})
        with urllib.request.build_opener(NoRedirect).open(request, timeout=15) as response:
            raw = response.read(256 * 1024 + 1)
        if not raw or len(raw) > 256 * 1024:
            raise ValueError('Image size limit')
        extension = 'png' if raw.startswith(b'\x89PNG\r\n\x1a\n') else 'jpg' if raw.startswith(b'\xff\xd8\xff') else None
        if not extension:
            raise ValueError('Raster image required')
        name = 'catalog-' + hashlib.sha256(raw).hexdigest()[:24] + '.' + extension
        target = PUBLIC / 'images/coins' / name
        if target.exists() and target.read_bytes() != raw:
            raise ValueError('Image content collision')
        target.write_bytes(raw)
        return row['id'], '/images/coins/' + name, None
    except Exception as error:
        return row['id'], None, type(error).__name__


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshots', type=Path, required=True)
    args = parser.parse_args()
    report_path = args.snapshots / 'coin-enrichment.json'
    if report_path.exists():
        raise ValueError('Fresh enrichment report required')
    raw = CATALOG.read_bytes()
    catalog = json.loads(raw)
    known = {coin['id']: coin for coin in catalog['coins']}
    rows, inputs = {}, {}
    for path in sorted(args.snapshots.glob('markets-page-*.json')):
        payload = path.read_bytes()
        if len(payload) > 4 * 1024 * 1024:
            raise ValueError('Bounded public snapshot required')
        page = json.loads(payload)
        if not isinstance(page, list) or len(page) > 250:
            raise ValueError('Market page schema')
        inputs[str(path.relative_to(ROOT))] = hashlib.sha256(payload).hexdigest()
        for row in page:
            if row.get('id') in known:
                rows.setdefault(row['id'], row)
    (PUBLIC / 'images/coins').mkdir(exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        images = list(pool.map(artwork, rows.values()))
    for coin_id, path, error in images:
        if path:
            known[coin_id]['logo'] = path
    for coin_id, row in rows.items():
        known[coin_id]['market'] = {
            'priceUsd': number(row.get('current_price')),
            'change24h': number(row.get('price_change_percentage_24h')),
            'marketCapUsd': number(row.get('market_cap')),
            'volume24hUsd': number(row.get('total_volume')),
            'rank': number(row.get('market_cap_rank')),
            'observedAt': row.get('last_updated'),
            'source': 'CoinGecko saved public market observation',
        }
    catalog['coins'].sort(key=lambda c: (c.get('market', {}).get('rank') or math.inf, c['name'].casefold(), c['id']))
    encoded = json.dumps(catalog, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()
    if len(encoded) >= 6 * 1024 * 1024:
        raise ValueError('Preview catalog size limit')
    CATALOG.write_bytes(encoded)
    report = {
        'base_catalog_sha256': hashlib.sha256(raw).hexdigest(),
        'catalog_sha256': hashlib.sha256(encoded).hexdigest(),
        'public_snapshot_inputs_sha256': inputs,
        'coins_preserved': len(known), 'networks_preserved': len(catalog['networks']),
        'coins_with_market_observations': len(rows),
        'new_coin_logos': sum(bool(path) for _, path, _ in images),
        'image_gaps': [{'id': i, 'reason': e} for i, path, e in images if not path],
        'not_a_security_or_tradability_verification': True,
        'live_quotes_enabled': False, 'production_ready': False,
    }
    report_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    provenance_path = CATALOG.with_suffix('.provenance.json')
    provenance = json.loads(provenance_path.read_text(encoding='utf-8'))
    provenance.update(sha256=report['catalog_sha256'],
                      coin_enrichment_report=str(report_path.relative_to(ROOT)),
                      coin_enrichment_report_sha256=hashlib.sha256(report_path.read_bytes()).hexdigest())
    provenance_path.write_text(json.dumps(provenance, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({key: report[key] for key in ('coins_preserved', 'networks_preserved', 'coins_with_market_observations', 'new_coin_logos')}))


if __name__ == '__main__':
    main()
