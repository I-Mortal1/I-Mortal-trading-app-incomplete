"""Check generated offline preview metadata and icon inventory before cloud build."""
import argparse
import json
import plistlib
import struct
import re
from pathlib import Path

RELEASE_POLICY = {
    'SWIFT_OPTIMIZATION_LEVEL': '-O', 'SWIFT_COMPILATION_MODE': 'wholemodule',
    'DEBUG_INFORMATION_FORMAT': 'dwarf-with-dsym', 'STRIP_INSTALLED_PRODUCT': 'YES',
    'STRIP_STYLE': 'non-global', 'STRIP_SWIFT_SYMBOLS': 'YES', 'COPY_PHASE_STRIP': 'YES',
    'ENABLE_TESTABILITY': 'NO', 'GCC_SYMBOLS_PRIVATE_EXTERN': 'YES', 'DEAD_CODE_STRIPPING': 'YES',
}


def require(condition, code):
    if not condition:
        raise ValueError(code)


def release_settings(project, platform):
    # Closed grammar of prepare-apple-wallet-project.py, not a general PBX parser.
    objects = {}
    for identifier, body in re.findall(r'^([A-F0-9]{24}) = \{ (.*) \};$', project, re.M):
        require(identifier not in objects, 'DUPLICATE_PROJECT_OBJECT')
        objects[identifier] = body
    targets = [body for body in objects.values() if body.startswith('isa = PBXNativeTarget;')
               and f'name = "I-MortalWalletPreview ({platform})";' in body]
    require(len(targets) == 1, 'EXACT_APPLE_TARGET_REQUIRED')
    links = re.findall(r'buildConfigurationList = ([A-F0-9]{24});', targets[0])
    require(len(links) == 1 and links[0] in objects, 'TARGET_CONFIGURATION_REQUIRED')
    group = objects[links[0]]
    require(group.startswith('isa = XCConfigurationList;'), 'CONFIGURATION_LIST_REQUIRED')
    lists = re.findall(r'buildConfigurations = \(([^()]*)\)', group)
    require(len(lists) == 1, 'CONFIGURATION_MEMBERS_REQUIRED')
    identifiers = [value.strip() for value in lists[0].split(',') if value.strip()]
    require(len(identifiers) == 2 and len(set(identifiers)) == 2, 'DEBUG_AND_RELEASE_REQUIRED')
    configurations = {}
    for identifier in identifiers:
        require(identifier in objects, 'CONFIGURATION_OBJECT_REQUIRED')
        body = objects[identifier]
        require(body.startswith('isa = XCBuildConfiguration;'), 'BUILD_CONFIGURATION_REQUIRED')
        names = re.findall(r'(?:^|; )name = (Debug|Release);', body)
        require(len(names) == 1 and names[0] not in configurations, 'UNIQUE_CONFIGURATION_REQUIRED')
        settings = re.findall(r'buildSettings = \{ ([^{}]*)\};', body)
        require(len(settings) == 1, 'CLOSED_BUILD_SETTINGS_REQUIRED')
        parsed = {}
        for entry in settings[0].split(';'):
            if not entry.strip():
                continue
            pair = entry.split('=', 1)
            require(len(pair) == 2, 'SETTING_PAIR_REQUIRED')
            key, value = (v.strip() for v in pair)
            require(re.fullmatch(r'[A-Z0-9_]+', key) is not None and key not in parsed, 'UNIQUE_SETTING_REQUIRED')
            if value.startswith('"'):
                require(value.endswith('"') and len(value) >= 2, 'SETTING_QUOTING_REQUIRED')
                value = value[1:-1]
            parsed[key] = value
        configurations[names[0]] = parsed
    require(set(configurations) == {'Debug', 'Release'}, 'DEBUG_AND_RELEASE_REQUIRED')
    result = configurations['Release']
    expected = dict(RELEASE_POLICY, SDKROOT='iphoneos' if platform == 'iOS' else 'macosx', GENERATE_INFOPLIST_FILE='NO')
    if platform == 'macOS':
        expected.update(ENABLE_APP_SANDBOX='YES', CODE_SIGN_ENTITLEMENTS='WalletPreview-macOS.entitlements')
    require(all(result.get(k) == v for k, v in expected.items()), 'APPLE_RELEASE_HARDENING_REQUIRED')
    return result


def check(root):
    root = Path(root)
    ios = plistlib.loads((root / 'Info-iOS.plist').read_bytes())
    require(set(ios['UISupportedInterfaceOrientations']) == {
        'UIInterfaceOrientationPortrait', 'UIInterfaceOrientationPortraitUpsideDown',
        'UIInterfaceOrientationLandscapeLeft', 'UIInterfaceOrientationLandscapeRight'}, 'IOS_ORIENTATION_POLICY_REQUIRED')
    mac = plistlib.loads((root / 'Info-macOS.plist').read_bytes())
    require(ios['ITSAppUsesNonExemptEncryption'] is False, 'OFFLINE_PREVIEW_ENCRYPTION_METADATA_REQUIRED')
    require(mac['ITSAppUsesNonExemptEncryption'] is False, 'OFFLINE_PREVIEW_ENCRYPTION_METADATA_REQUIRED')
    require(mac['LSApplicationCategoryType'] == 'public.app-category.finance', 'MACOS_CATEGORY_REQUIRED')
    require(plistlib.loads((root / 'WalletPreview-macOS.entitlements').read_bytes()) == {'com.apple.security.app-sandbox': True}, 'MACOS_SANDBOX_REQUIRED')
    catalog = root / 'Assets.xcassets/AppIcon.appiconset'
    images = json.loads((catalog / 'Contents.json').read_text())['images']
    for item in images:
        require(re.fullmatch(r'[A-Za-z0-9_.-]+\.png', item['filename']) is not None and '..' not in item['filename'], 'SAFE_ICON_FILENAME_REQUIRED')
        raw = (catalog / item['filename']).read_bytes()
        require(raw[:8] == b'\x89PNG\r\n\x1a\n' and len(raw) >= 26, 'PNG_HEADER_REQUIRED')
        w, h, depth, color = struct.unpack('>IIBB', raw[16:26])
        scale = int(item.get('scale', '1x')[:-1])
        size = int(item['size'].split('x')[0]) * scale
        require(w == h == size and depth == 8 and color == 2, 'ICON_DIMENSIONS_REQUIRED')
    require(any(i.get('platform') == 'ios' and i['size'] == '1024x1024' for i in images), 'IOS_MARKETING_ICON_REQUIRED')
    require(len([i for i in images if i['idiom'] == 'mac']) == 10, 'MACOS_ICON_SLOTS_REQUIRED')
    project = (root / 'I-MortalWalletPreview.xcodeproj/project.pbxproj').read_text()
    require(project.count('GENERATE_INFOPLIST_FILE = NO') == 4, 'EXPLICIT_PLISTS_REQUIRED')
    require(project.count('CODE_SIGN_ENTITLEMENTS = WalletPreview-macOS.entitlements') == 2, 'MACOS_ENTITLEMENT_CONFIGURATIONS_REQUIRED')
    for platform in ('iOS', 'macOS'):
        release_settings(project, platform)
    print(json.dumps({'distribution_metadata': 'passed', 'icon_slots': len(images), 'release_settings_verified': ['iOS', 'macOS'], 'full_swift_identifier_obfuscation': False, 'production_ready': False}))

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    check(parser.parse_args().project)
