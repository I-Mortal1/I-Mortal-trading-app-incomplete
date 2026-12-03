"""Export existing wallet screens for an offline native UI preview, never authentication."""
# I_Mortal: deny before imports, catalog reads or transformation setup.
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
from html import escape
from html.parser import HTMLParser
from pathlib import Path
import argparse
import hashlib
import json
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / 'components/account-authentication-host/wwwroot'
VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'}
CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; media-src 'self'; font-src 'self'; connect-src 'none'; form-action 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'"
ASSETS = {
    '/images/ui/I_MortalLOGO.jpg': 'logo.jpg',
    '/images/ui/Background_login/background1.png': 'background.png',
    '/images/ui/linkICONS/GITHUBLOGO.png': 'github.png',
    '/images/ui/linkICONS/TWITTERLOGO.jpg': 'twitter.jpg',
    '/images/ui/brands/oneclaw.png': 'oneclaw.png',
    '/images/ui/brands/bnkr.png': 'bnkr.png',
    '/images/ui/tradingview-icon.png': 'tradingview.png',
    '/images/ui/brands/oneclaw-wordmark.woff2': 'oneclaw-wordmark.woff2',
    '/images/ui/INTROVIDEO/logointro1.mp4': 'intro.mp4',
}
ASSETS.update({f'/images/ui/tokens/{symbol}.png': f'token-{symbol}.png' for symbol in ('ETH','WETH','WBTC','USDT','USDC','UNI','SOL','LINK','DAI','CRV','COMP','BTC','AAVE')})
for network in json.loads((ROOT / 'components/apple/WalletApp/preview-catalog.json').read_text(encoding='utf-8'))['networks']:
    if network.get('logo'):
        ASSETS[network['logo']] = 'network-' + Path(network['logo']).name
for coin in json.loads((ROOT / 'components/apple/WalletApp/preview-catalog.json').read_text(encoding='utf-8'))['coins']:
    if coin.get('logo'):
        if not re.fullmatch(r'/images/coins/catalog-[a-f0-9]{24}\.(png|jpg)', coin['logo']):
            raise ValueError('REVIEWED_COIN_LOGO_PATH_REQUIRED')
        ASSETS[coin['logo']] = 'coin-' + Path(coin['logo']).name
SOCIAL = {'https://github.com/I-Mortal1', 'https://x.com/imortaltrade?s=11'}


class Preview(HTMLParser):
    def __init__(self, include_catalog=True):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.skip = None
        self.styles = set()
        self.include_catalog = include_catalog

    def handle_starttag(self, tag, attrs):
        if self.skip:
            return
        if tag in ('script', 'iframe', 'object', 'style') or tag == 'video' and dict(attrs).get('id') != 'intro-video':
            self.skip = tag
            return
        a = dict(attrs)
        if tag == 'video':
            a.pop('src', None)
        if tag == 'source' and a.get('src', '').split('?')[0] == '/images/ui/INTROVIDEO/logointro1.mp4':
            self.out.append('<source src="intro.mp4" type="video/mp4">')
            return
        if tag in ('base', 'source', 'embed'):
            return
        a = {k: v for k, v in a.items() if not k.startswith('on') and k not in ('srcset', 'srcdoc', 'autofocus', 'autoplay')}
        if tag == 'meta' and a.get('http-equiv'):
            return
        if tag == 'link':
            if a.get('rel') != 'stylesheet':
                return
            name = a.get('href', '').split('?')[0].lstrip('/')
            if not re.fullmatch(r'[a-z-]+\.css', name):
                raise ValueError('CLOSED_PREVIEW_STYLES_REQUIRED')
            self.styles.add(name)
            a['href'] = name
        if tag == 'img':
            if a.get('id') == 'coin-logo':
                # Identity-bound local artwork is assigned by the offline adapter.
                # Keep the empty image slot, never its production/remote URL.
                a.pop('src', None)
                a['hidden'] = None
            elif a.get('src') not in ASSETS:
                return
            else:
                a['src'] = ASSETS[a['src']]
        if tag == 'form':
            if a.get('method') == 'dialog':
                a['data-preview-close'] = ''
            a.pop('action', None)
            a.pop('method', None)
        if tag in ('input', 'textarea') and a.get('type') != 'search':
            a['disabled'] = None
            a['autocomplete'] = 'off'
            a['title'] = 'Unavailable in offline preview. Do not enter real credentials.'
            a.pop('value', None)
        if tag in ('button', 'select'):
            a.pop('disabled', None)
        if tag == 'a':
            href = a.get('href', '')
            if href not in {'#login', '#register', '#main'} | SOCIAL:
                a['href'] = '#'
                a['aria-disabled'] = 'true'
            a.pop('target', None)
        if tag == 'dialog':
            a.pop('open', None)
        if tag == 'body':
            a['class'] = a.get('class', '').replace('intro-playing', '')
        if a.get('id') == 'login-background':
            a.pop('hidden', None)
        self.out.append('<' + tag + ''.join(' ' + k + ('' if v is None else '="' + escape(v, quote=True) + '"') for k, v in a.items()) + '>')
        if tag == 'head':
            self.styles.add('mobile-persistent-nav.css')
            catalog = ROOT / 'components/apple/WalletApp/preview-catalog.json'
            count = len(json.loads(catalog.read_text(encoding='utf-8'))['coins']) if self.include_catalog and catalog.is_file() else 0
            scripts = ''.join(f'<script defer src="preview-catalog-{i:03d}.js"></script>' for i in range((count + 249) // 250))
            self.out.append('<meta http-equiv="Content-Security-Policy" content="' + escape(CSP, quote=True) + '"><link rel="stylesheet" href="native-preview.css"><link rel="stylesheet" href="mobile-persistent-nav.css">' + scripts + '<script defer src="native-preview.js"></script>')
        if tag == 'body':
            self.out.append('<aside class="native-preview" aria-label="Offline preview"><strong>UI preview Â· accounts and transactions unavailable</strong><span>No credentials, account sessions or funds are used.</span><nav><a href="index.html#login">Sign in</a><a href="index.html#register">Create account</a><a href="wallet.html">Wallet</a><a href="wallet.html#activity">Transactions</a></nav></aside>')
        if a.get('id') == 'login-background':
            self.out.append('<img src="background.png" alt="">')

    def handle_endtag(self, tag):
        if self.skip:
            if tag == self.skip:
                self.skip = None
            return
        if tag not in VOID and tag not in ('iframe', 'object', 'style', 'script'):
            self.out.append('</' + tag + '>')

    def handle_data(self, data):
        if not self.skip:
            self.out.append(escape(data))


def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    catalog = ROOT / 'components/apple/WalletApp/preview-catalog.json'
    if not catalog.is_file() or catalog.stat().st_size > 6 * 1024 * 1024:
        raise ValueError('BOUNDED_PUBLIC_PREVIEW_CATALOG_REQUIRED')
    output = Path(output).absolute()
    if output.exists() or output.parent.resolve() != output.parent:
        raise ValueError('FRESH_PREVIEW_OUTPUT_REQUIRED')
    stage = output.with_name(output.name + '-source')
    if stage.exists():
        raise ValueError('FRESH_PREVIEW_STAGE_REQUIRED')
    stage.mkdir()
    sources = {'preview-catalog.json': hashlib.sha256(catalog.read_bytes()).hexdigest(),
               'scripts/build-apple-wallet-preview.py': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    payload = json.loads(catalog.read_text(encoding='utf-8'))
    coins = payload.pop('coins')
    for i, start in enumerate(range(0, len(coins), 250)):
        header = 'globalThis.imortalPreviewCatalog=' + json.dumps(payload, ensure_ascii=True) + ';globalThis.imortalPreviewCatalog.coins=[];\n' if i == 0 else ''
        (stage / f'preview-catalog-{i:03d}.js').write_text(header + 'globalThis.imortalPreviewCatalog.coins.push(...' + json.dumps(coins[start:start+250], ensure_ascii=True) + ');\n')
    styles = set()
    for name in ('index.html', 'wallet.html'):
        path = PUBLIC / name
        raw = path.read_bytes()
        sources[name] = hashlib.sha256(raw).hexdigest()
        parser = Preview(include_catalog=name == 'wallet.html'); parser.feed(raw.decode('utf-8')); parser.close()
        (stage / name).write_text('<!doctype html>\n' + ''.join(parser.out), encoding='utf-8')
        styles |= parser.styles
    for name in sorted(styles):
        path = PUBLIC / name
        raw = path.read_bytes()
        sources[name] = hashlib.sha256(raw).hexdigest()
        def asset_url(match):
            source = match[1].strip().strip('"\'')
            if source not in ASSETS:
                raise ValueError('UNREVIEWED_PREVIEW_STYLE_ASSET')
            return 'url("' + ASSETS[source] + '")'
        css = re.sub(r'url\(([^)]*)\)', asset_url, raw.decode('utf-8'), flags=re.I)
        if '@import' in css:
            raise ValueError('EXTERNAL_PREVIEW_STYLE_DENIED')
        (stage / name).write_text(css, encoding='utf-8')
    for source, name in ASSETS.items():
        file = PUBLIC / source.lstrip('/')
        if file.is_symlink() or file.stat().st_size > 8 * 1024 * 1024:
            raise ValueError('BOUNDED_PREVIEW_ASSET_REQUIRED')
        shutil.copyfile(file, stage / name)
        sources[source.lstrip('/')] = hashlib.sha256(file.read_bytes()).hexdigest()
    native = ROOT / 'components/apple/WalletApp'
    for name in ('native-preview.js', 'native-preview.css'):
        sources['components/apple/WalletApp/' + name] = hashlib.sha256((native / name).read_bytes()).hexdigest()
        shutil.copyfile(native / name, stage / name)
    # Bundle only reviewed presentation helpers, never production account/API code.
    helpers = []
    for name in ('bankr-keyboard.mjs', 'mobile-menu-dismiss.mjs', 'ui-feedback.mjs', 'mobile-persistent-nav.mjs', 'wallet-token-search.js'):
        raw = (PUBLIC / name).read_text(encoding='utf-8')
        sources[name] = hashlib.sha256(raw.encode()).hexdigest()
        if name == 'wallet-token-search.js':
            raw = raw.replace("import {bindBankrKeyboard} from './bankr-keyboard.mjs';", '').replace("if(typeof document!=='undefined')mountWalletTokenSearch();", '')
        if name == 'mobile-menu-dismiss.mjs':
            raw = raw.replace("if(typeof document!=='undefined')mountMobileMenuDismiss();", '')
        if name == 'ui-feedback.mjs':
            raw = raw.replace("if(typeof document!=='undefined')mountUIFeedback();", '')
        if name == 'mobile-persistent-nav.mjs':
            raw = raw.replace("if(typeof document!=='undefined')mountPersistentNavigation();", '')
        helpers.append(raw.replace('export function ', 'function '))
    script = stage / 'native-preview.js'
    script.write_text('\n'.join(helpers) + '\n' + script.read_text(encoding='utf-8'), encoding='utf-8')
    intro = (PUBLIC / 'intro.js').read_text(encoding='utf-8')
    sources['intro.js'] = hashlib.sha256(intro.encode()).hexdigest()
    script.write_text(script.read_text(encoding='utf-8') + "\nif (document.getElementById('intro-video')) {\n" + intro + "\nscreen.addEventListener('close', finish);\n}\n", encoding='utf-8')
    subprocess.run(['node', str(ROOT / 'tools/release-hardening/harden-web.mjs'), '--source', str(stage), '--output', str(output)], check=True, timeout=300)
    (output / 'preview-provenance.json').write_text(json.dumps({'scope': 'offline-ui-preview-only', 'source_sha256': sources,
        'credentials_enabled': False, 'wallet_connected': False, 'production_ready': False}, indent=2) + '\n')
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    print(build(parser.parse_args().output))
