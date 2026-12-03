#!/usr/bin/env python3
"""Actual GTK/WebKit host window + untrusted TLS rejection, not wallet activation.

Run using the installed native host's Python, isolated D-Bus and a usable display.
Never disable WebKit sandboxing, TLS checks or install a trust exception to pass.
"""
import argparse
import hashlib
import http.server
import importlib.machinery
import json
import os
from pathlib import Path
import resource
import ssl
import subprocess
import tempfile
import threading


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists() or not args.report.is_absolute() or args.report.parent.resolve() != args.report.parent:
        raise SystemExit('Fresh canonical report required')
    if any(k.startswith('WEBKIT_') and k not in ('WEBKIT_EXEC_PATH','WEBKIT_INJECTED_BUNDLE_PATH') for k in os.environ):
        raise SystemExit('Unreviewed WebKit overrides rejected')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    import imortal_host
    if (not isinstance(imortal_host.__loader__, importlib.machinery.ExtensionFileLoader)
            or hashlib.sha256(Path(imortal_host.__file__).read_bytes()).hexdigest() != args.expected_sha256):
        raise SystemExit('Wrong installed native host')
    try:
        imortal_host.require_runtime_helpers()
    except RuntimeError:
        report = dict(scope='native-linux-gui-preflight-only',status='blocked',
                      failure_code='COMPLETE_STANDARD_WEBKIT_RUNTIME_REQUIRED',
                      native_sha256=args.expected_sha256,gui_verified=False,tls_check_executed=False,
                      sandbox_disabled=False,tls_bypassed=False,production_ready=False,live_signing_enabled=False)
        with args.report.open('x') as file: json.dump(report,file,indent=2); file.write('\n')
        print(json.dumps(report)); return 2
    import gi
    gi.require_version('Gtk', '4.0'); gi.require_version('WebKit', '6.0')
    from gi.repository import Gtk, WebKit, GLib
    observed = dict(window_created=False,developer_extras_disabled=False,popup_creation_disabled=False,
                    tls_rejection_observed=False,fixture_body_requests=0,timed_out=False)
    attached = set()

    def watch(window, *_):
        view = window.get_child()
        if not isinstance(view, WebKit.WebView) or id(view) in attached:
            return
        attached.add(id(view)); observed['window_created'] = True
        settings = view.get_settings()
        observed['developer_extras_disabled'] = not settings.get_enable_developer_extras()
        observed['popup_creation_disabled'] = not settings.get_javascript_can_open_windows_automatically()
        def denied(_view, _uri, _certificate, _errors):
            observed['tls_rejection_observed'] = True
            GLib.idle_add(lambda: (window.close(), False)[1])
            return False  # Preserve the host's default certificate denial.
        view.connect('load-failed-with-tls-errors', denied)

    model = Gtk.Window.get_toplevels()
    def windows_changed(model, position, removed, added):
        for index in range(position, position + added):
            window = model.get_item(index)
            window.connect('notify::child', watch); watch(window)
    model.connect('items-changed', windows_changed)
    def timeout():
        observed['timed_out'] = True
        app = Gtk.Application.get_default()
        if app:
            for window in app.get_windows(): window.close()
            app.quit()
        return False
    GLib.timeout_add_seconds(12, timeout)
    class Fixture(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_GET(self):
            observed['fixture_body_requests'] += 1
            self.send_response(200); self.end_headers(); self.wfile.write(b'UNTRUSTED_FIXTURE_MUST_NOT_LOAD')
    with tempfile.TemporaryDirectory(prefix='imortal-gui-tls-fixture-') as directory:
        root = Path(directory); key = root / 'test-only.key'; cert = root / 'test-only.pem'
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1',
                        '-keyout',str(key),'-out',str(cert)],capture_output=True,check=True,timeout=20,umask=0o077)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(cert,key)
        server = http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture)
        server.socket = context.wrap_socket(server.socket,server_side=True)
        thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        try:
            code = imortal_host.main({'walletUrl': 'https://127.0.0.1:' + str(server.server_port) + '/'})
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=3)
    passed = (code == 0 and observed['window_created'] and observed['developer_extras_disabled']
              and observed['popup_creation_disabled'] and observed['tls_rejection_observed']
              and observed['fixture_body_requests'] == 0 and not observed['timed_out'])
    report = dict(scope='native-linux-window-and-untrusted-tls-negative-check-only',passed=passed,
                  observed=observed,native_sha256=args.expected_sha256,sandbox_disabled=False,
                  tls_exception_added=False,positive_wallet_load_verified=False,
                  worker_configured=False,hardware_verified=False,production_ready=False,live_signing_enabled=False)
    with args.report.open('x') as file: json.dump(report,file,indent=2); file.write('\n')
    print(json.dumps(report)); return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
