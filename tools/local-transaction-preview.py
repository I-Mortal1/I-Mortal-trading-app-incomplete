"""Loopback, static, account-free preview for VS Code's embedded browser.

The real HTTPS wallet keeps its certificate and frame-ancestors protections.
This server never proxies APIs, accepts credentials or enables trading.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, unquote, parse_qs
import argparse
import mimetypes
import shutil

ROOT = Path(__file__).resolve().parents[1] / 'components/account-authentication-host/wwwroot'
ALLOWED = {'.js', '.mjs', '.css', '.json', '.png', '.svg', '.jpg', '.jpeg', '.webp', '.ico', '.woff', '.woff2', '.ttf', '.mp4', '.txt'}
LANDING = '/wallet.html?preview=1#activity'

class PreviewHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass  # Never log cookies, credentials, request bodies or URL parameters.

    def headers_for(self, status, content_type='text/plain; charset=utf-8', length=0):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(length))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        # Frame embedding is intentionally allowed for this empty static preview.
        # Real account APIs and the HTTPS wallet are never exposed by it.
        self.send_header('Content-Security-Policy', "connect-src 'self'; form-action 'none'; base-uri 'self'; object-src 'none'")

    def do_GET(self):
        self.read_asset(False)

    def do_HEAD(self):
        self.read_asset(True)

    def read_asset(self, head):
        url = urlsplit(self.path)
        if url.path in ('/', '/index.html') or url.path == '/wallet.html' and parse_qs(url.query).get('preview') != ['1']:
            self.headers_for(302)
            self.send_header('Location', LANDING)
            self.end_headers()
            return
        decoded = unquote(url.path)
        if '\x00' in decoded or '\\' in decoded or any(part.startswith('.') for part in decoded.split('/') if part):
            self.headers_for(404); self.end_headers(); return
        target = (ROOT / decoded.lstrip('/')).resolve()
        root = ROOT.resolve()
        if not target.is_relative_to(root) or not target.is_file() or target.suffix not in ALLOWED and target != root / 'wallet.html':
            self.headers_for(404); self.end_headers(); return
        if target.suffix == '.html' and target != root / 'wallet.html':
            self.headers_for(404); self.end_headers(); return
        mime = 'text/javascript' if target.suffix in ('.mjs', '.js') else mimetypes.guess_type(str(target))[0] or 'application/octet-stream'
        with target.open('rb') as source:
            self.headers_for(200, mime, target.stat().st_size)
            self.end_headers()
            if not head:
                shutil.copyfileobj(source, self.wfile)

    def deny_write(self):
        self.headers_for(405)
        self.send_header('Allow', 'GET, HEAD')
        self.end_headers()

    do_POST = do_PUT = do_PATCH = do_DELETE = deny_write

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    args = parser.parse_args()
    if not ROOT.is_dir() or not 1024 <= args.port <= 65535:
        raise SystemExit('Valid public UI root and unprivileged port required.')
    server = ThreadingHTTPServer(('127.0.0.1', args.port), PreviewHandler)
    server.daemon_threads = True
    print(f'Account-free preview: http://127.0.0.1:{args.port}{LANDING}', flush=True)
    server.serve_forever()

if __name__ == '__main__':
    main()
