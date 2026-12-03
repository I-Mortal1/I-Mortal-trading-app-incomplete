"""Package the permissionless companion for Safari; unsigned software checks only."""
# I_Mortal: deny before imports or toolchain/path initialization.
raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
import argparse
import hashlib
from html.parser import HTMLParser
import importlib.util
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / 'components/browser-extension'
BRAND = ROOT / 'components/apple/BrandAssets.xcassets/AppIcon.appiconset'
NATIVE_HANDLER = ROOT / 'components/apple/SafariCompanion/SafariWebExtensionHandler.swift'
FILES = {'manifest.json', 'popup.html', 'popup.css', 'README.md'} | {'icons/icon-' + str(size) + '.png' for size in (16, 32, 48, 128, 512)}
CSP = "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; connect-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'"


def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('DUPLICATE_EXTENSION_FIELD')
        value[key] = item
    return value


def validate_extension(folder=EXTENSION, brand=BRAND):
    folder = Path(folder)
    entries = list(folder.rglob('*'))
    if any(path.is_symlink() for path in entries):
        raise ValueError('LINKED_EXTENSION_INPUT')
    files = {path.relative_to(folder).as_posix(): path for path in entries if path.is_file()}
    if set(files) != FILES or any(path.stat().st_size > 1024 * 1024 for path in files.values()):
        raise ValueError('CLOSED_EXTENSION_INPUTS_REQUIRED')
    manifest = json.loads(files['manifest.json'].read_text(), object_pairs_hook=unique)
    expected_keys = {'manifest_version', 'name', 'version', 'description', 'icons', 'action', 'content_security_policy'}
    if set(manifest) != expected_keys or manifest['manifest_version'] != 3 or manifest['name'] != 'I-MortalWallet':
        raise ValueError('PERMISSIONLESS_COMPANION_MANIFEST_REQUIRED')
    if manifest['content_security_policy'] != {'extension_pages': CSP}:
        raise ValueError('OFFLINE_EXTENSION_CSP_REQUIRED')
    if manifest['action'] != {'default_title': 'I-MortalWallet', 'default_popup': 'popup.html', 'default_icon': {'16': 'icons/icon-16.png', '32': 'icons/icon-32.png'}}:
        raise ValueError('REVIEWED_EXTENSION_ACTION_REQUIRED')
    if manifest['icons'] != {str(n): 'icons/icon-' + str(n) + '.png' for n in (16, 32, 48, 128, 512)}:
        raise ValueError('REVIEWED_EXTENSION_ICONS_REQUIRED')
    class InertPopup(HTMLParser):
        def handle_starttag(self, tag, attrs):
            if tag not in ('html', 'head', 'meta', 'title', 'link', 'body', 'main', 'img', 'h1', 'p'):
                raise ValueError('ACTIVE_EXTENSION_SURFACE_DENIED')
            for name, value in attrs:
                if name.startswith('on') or name in ('srcdoc', 'style', 'http-equiv'):
                    raise ValueError('ACTIVE_EXTENSION_SURFACE_DENIED')
                if name in ('src', 'href') and value not in ('popup.css', 'icons/icon-512.png'):
                    raise ValueError('EXTERNAL_EXTENSION_RESOURCE_DENIED')
    InertPopup().feed(files['popup.html'].read_text())
    css = files['popup.css'].read_text()
    if re.search(r'@import|url\s*\(|expression\s*\(', css, re.I):
        raise ValueError('EXTERNAL_EXTENSION_STYLE_DENIED')
    spec = importlib.util.spec_from_file_location('brand_png', ROOT / 'tools/release-hardening/png_structure.py')
    png = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(png)
    for size in (16, 32, 48, 128, 512):
        raw = files['icons/icon-' + str(size) + '.png'].read_bytes()
        checked = png.inspect_png(raw)
        if checked['width'] != size or checked['height'] != size or raw != (brand / ('icon-' + str(size) + '.png')).read_bytes():
            raise ValueError('SHARED_BRAND_ICON_REQUIRED')
    return {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in sorted(files.items())}


def select_scheme(names, os_name):
    candidates = [name for name in names if name.startswith('I-MortalWallet') and os_name.lower() in name.lower()]
    if len(candidates) == 1:
        return candidates[0]
    if not candidates and 'I-MortalWallet' in names:
        return 'I-MortalWallet'
    raise ValueError('SAFARI_PLATFORM_SCHEME_REQUIRED')


def install_native_boundary(output):
    output = Path(output).resolve()
    handlers = list(output.rglob('SafariWebExtensionHandler.swift'))
    if len(handlers) != 1 or handlers[0].is_symlink() or not handlers[0].resolve().is_relative_to(output):
        raise ValueError('ONE_GENERATED_NATIVE_HANDLER_REQUIRED')
    if NATIVE_HANDLER.is_symlink() or not NATIVE_HANDLER.is_file():
        raise ValueError('REVIEWED_NATIVE_HANDLER_REQUIRED')
    raw = NATIVE_HANDLER.read_bytes()
    if len(raw) > 4096:
        raise ValueError('BOUNDED_NATIVE_HANDLER_REQUIRED')
    handlers[0].write_bytes(raw)
    if handlers[0].read_bytes() != raw:
        raise ValueError('NATIVE_HANDLER_COPY_FAILED')
    return hashlib.sha256(raw).hexdigest()


def install_app_icons(output, brand=BRAND):
    """Replace template icons in fresh generated output, without orphan files."""
    output = Path(output).resolve()
    catalogs = list(output.rglob('*.appiconset'))
    if not catalogs:
        raise ValueError('GENERATED_APP_ICON_CATALOG_REQUIRED')
    brand = Path(brand)
    source = json.loads((brand / 'Contents.json').read_text(encoding='utf-8-sig'))
    # Modern iOS uses one opaque 1024px source; retain all macOS size slots.
    images = [item for item in source['images'] if item['idiom'] == 'mac']
    images.append({'idiom': 'universal', 'platform': 'ios', 'size': '1024x1024',
                   'filename': 'icon-1024.png'})
    names = {item['filename'] for item in images}
    payloads = {name: (brand / name).read_bytes() for name in names}
    # Validate every destination before replacing any generated template file.
    for catalog in catalogs:
        if catalog.is_symlink() or not catalog.resolve().is_relative_to(output):
            raise ValueError('LINKED_GENERATED_ICON_CATALOG')
        if any(not p.is_file() or p.is_symlink() for p in catalog.iterdir()):
            raise ValueError('UNEXPECTED_GENERATED_ICON_ENTRY')
    for catalog in catalogs:
        for path in catalog.iterdir():
            path.unlink()
        for name, raw in payloads.items():
            (catalog / name).write_bytes(raw)
        (catalog / 'Contents.json').write_text(json.dumps(
            {'images': images, 'info': {'author': 'xcode', 'version': 1}}, indent=2) + '\n')


def build(output):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    source = validate_extension()
    if platform.system() != 'Darwin':
        raise ValueError('APPLE_SDK_REQUIRED')
    output = Path(output).absolute()
    if output.exists() or output.is_symlink() or output.parent.resolve() != output.parent:
        raise ValueError('FRESH_CANONICAL_SAFARI_OUTPUT_REQUIRED')
    tool = None
    for name in ('safari-web-extension-packager', 'safari-web-extension-converter'):
        found = subprocess.run(['xcrun', '--find', name], capture_output=True, text=True, timeout=30)
        if found.returncode == 0:
            tool = name
            break
    if tool is None:
        raise ValueError('SAFARI_PACKAGER_REQUIRED')
    output.mkdir(mode=0o700)
    subprocess.run(['xcrun', tool, str(EXTENSION), '--project-location', str(output / 'Generated'),
                    '--app-name', 'I-MortalWallet', '--bundle-identifier', 'com.imortal.wallet',
                    '--swift', '--copy-resources', '--no-open', '--no-prompt'], check=True, timeout=120)
    projects = list(output.rglob('*.xcodeproj'))
    if len(projects) != 1:
        raise ValueError('ONE_GENERATED_SAFARI_PROJECT_REQUIRED')
    project = projects[0]
    # Apple's default template logs and echoes arbitrary native messages.
    # Replace it before compiling with the explicitly disconnected boundary.
    native_handler_hash = install_native_boundary(output)
    install_app_icons(output)
    for path in output.rglob('Icon.png'):
        if not path.is_symlink() and path.is_file() and path.resolve().is_relative_to(output):
            shutil.copyfile(BRAND / 'icon-512.png', path)
    listed = subprocess.run(['xcodebuild', '-project', str(project), '-list', '-json'],
                            check=True, capture_output=True, text=True, timeout=60)
    names = json.loads(listed.stdout).get('project', {}).get('schemes', [])
    print(json.dumps({'generated_safari_schemes': names}), flush=True)
    spec = importlib.util.spec_from_file_location('apple_release_policy', ROOT / 'scripts/apple-native-ci.py')
    policy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(policy)
    builds = []
    for os_name, sdk, destination in (('macOS', 'macosx', 'generic/platform=macOS'),
                                      ('iOS', 'iphonesimulator', 'generic/platform=iOS Simulator')):
        scheme = select_scheme(names, os_name)
        command = ['xcodebuild', '-project', str(project), '-scheme', scheme, '-configuration', 'Release',
                   '-sdk', sdk, '-destination', destination, '-derivedDataPath', str(output / ('Derived-' + os_name)),
                   '-xcconfig', str(ROOT / 'components/apple/ReleaseHardening.xcconfig'),
                   'CODE_SIGNING_ALLOWED=NO', 'CODE_SIGNING_REQUIRED=NO', 'CODE_SIGN_IDENTITY=']
        effective = subprocess.run(command + ['-showBuildSettings', '-json'], check=True, capture_output=True, text=True, timeout=60)
        settings = json.loads(effective.stdout)
        if not isinstance(settings, list) or not settings:
            raise ValueError('SAFARI_RELEASE_SETTINGS_REQUIRED')
        application_seen = False
        for entry in settings:
            values = entry.get('buildSettings', {})
            print(json.dumps({'safari_platform': os_name, 'target': entry.get('target'),
                              'bundle_id': values.get('PRODUCT_BUNDLE_IDENTIFIER'),
                              'product_type': values.get('PRODUCT_TYPE'),
                              'release_settings': {k: values.get(k) for k in policy.DIAGNOSTIC_RELEASE_SETTINGS}}), flush=True)
            for key, expected in policy.DIAGNOSTIC_RELEASE_SETTINGS.items():
                if values.get(key, '' if key == 'CODE_SIGN_IDENTITY' else None) != expected:
                    raise ValueError('SAFARI_UNSIGNED_RELEASE_POLICY_MISMATCH')
            if values.get('PRODUCT_TYPE') == 'com.apple.product-type.application':
                application_seen = True
                if values.get('PRODUCT_BUNDLE_IDENTIFIER') != 'com.imortal.wallet':
                    raise ValueError('SAFARI_CONTAINING_APP_ID_MISMATCH')
        if not application_seen:
            raise ValueError('SAFARI_CONTAINING_APP_REQUIRED')
        subprocess.run(command + ['build'], check=True, timeout=900)
        builds.append({'platform': os_name, 'scheme': scheme, 'unsigned_release_build_passed': True})
    if validate_extension() != source:
        raise ValueError('EXTENSION_SOURCE_CHANGED_DURING_BUILD')
    return {'scope': 'safari-companion-unsigned-software-checks-only', 'status': 'passed',
            'tool': tool, 'generated_project': str(project), 'builds': builds, 'source_sha256': source,
            'native_handler_sha256': native_handler_hash, 'native_messages_logged_or_echoed': False,
            'original_logo_used': True, 'wallet_backend_connected': False, 'signed_installation_verified': False,
            'browser_enablement_verified': False, 'production_ready': False, 'live_signing_enabled': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.report.exists() or not args.report.parent.is_dir():
        raise SystemExit('NEW_REPORT_DESTINATION_REQUIRED')
    result = build(args.output)
    with args.report.open('x') as report:
        json.dump(result, report, indent=2)
        report.write('\n')
    print(json.dumps(result))
