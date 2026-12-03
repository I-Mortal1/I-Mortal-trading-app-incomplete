#!/usr/bin/env python3
"""Developer diagnostics only: no native session, credentials or private calls."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parent
pins = json.loads((root / 'tool-pins.json').read_text())
commands = {
    'binance': ['spot', 'ticker-price', '--symbol', 'BTCUSDT'],
    'coinbase': ['products', 'ticker', 'BTC-USD'],
    'bitget': ['--read-only', 'market', '--action', 'tickers', '--category', 'SPOT', '--symbol', 'BTCUSDT'],
    'okx': ['market', 'ticker', 'BTC-USDT', '--json']
}
node = shutil.which('node')


def check(exchange):
    pin = pins[exchange]
    entry = root / pin['entry']
    result = dict(exchangeId=exchange, version=pin['version'], publicTickerVerified=False,
                  authenticatedImortalAccount=False, liveOrdersSubmitted=False)
    if entry.is_symlink() or hashlib.sha256(entry.read_bytes()).hexdigest() != pin['sha256']:
        return dict(result, error='UNVERIFIED_OFFICIAL_CLI')
    with tempfile.TemporaryDirectory(prefix='imortal-vendor-public-') as directory:
        env = dict(PATH='/usr/bin:/bin', HOME=directory, XDG_CONFIG_HOME=directory,
                   XDG_DATA_HOME=directory, XDG_CACHE_HOME=directory, LANG='C.UTF-8', NO_COLOR='1')
        try:
            run = subprocess.run([node, str(entry), *commands[exchange]], cwd=directory, env=env,
                                 capture_output=True, text=True, timeout=20)
            if run.returncode:
                return dict(result, error='PUBLIC_COMMAND_FAILED', exitCode=run.returncode)
            value = json.loads(run.stdout)
            if exchange == 'binance':
                verified = value.get('symbol') == 'BTCUSDT' and float(value['price']) > 0
            elif exchange == 'okx':
                rows = value if isinstance(value, list) else value.get('data', []) if value.get('code') == '0' else []
                verified = len(rows) == 1 and rows[0]['instId'] == 'BTC-USDT' and float(rows[0]['last']) > 0
            elif exchange == 'bitget':
                verified = (value.get('code') == '00000' or value.get('endpoint') == 'GET /api/v3/market/tickers') and len(value.get('data', [])) == 1 and value['data'][0]['symbol'] == 'BTCUSDT' and float(value['data'][0]['lastPrice']) > 0
            else:
                verified = value.get('product_id') == 'BTC-USD' and float(value['price']) > 0
            return dict(result, publicTickerVerified=verified, error=None if verified else 'UNREVIEWED_RESPONSE_SCHEMA')
        except subprocess.TimeoutExpired:
            return dict(result, error='PUBLIC_COMMAND_TIMEOUT')
        except (ValueError, KeyError, TypeError):
            return dict(result, error='UNREVIEWED_RESPONSE_SCHEMA')


if __name__ == '__main__':
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(check, commands))
    print(json.dumps(results, indent=2))
