"""Prepare a fresh standalone iOS/macOS offline wallet UI project."""
import argparse
import importlib.util
import json
import plistlib
import re
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]


def prepare(output, resources, apple_team_id=None):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    if apple_team_id is not None and not re.fullmatch(r"[A-Z0-9]{10}", apple_team_id):
        raise ValueError("PUBLIC_APPLE_TEAM_ID_REQUIRED")
    output, resources = Path(output).absolute(), Path(resources).resolve()
    if output.exists() or output.parent.resolve() != output.parent:
        raise ValueError('FRESH_NATIVE_PREVIEW_PROJECT_REQUIRED')
    if not (resources / 'index.html').is_file() or not (resources / 'native-preview.js').is_file():
        raise ValueError('TRANSFORMED_PREVIEW_RESOURCES_REQUIRED')
    output.mkdir()
    shutil.copyfile(ROOT / 'components/apple/WalletApp/IMortalWalletApp.swift', output / 'IMortalWalletApp.swift')
    shutil.copytree(resources, output / 'WalletPreview')
    assets = output / 'Assets.xcassets'
    (assets / 'AppIcon.appiconset').mkdir(parents=True)
    (assets / 'Contents.json').write_text('{"info":{"author":"xcode","version":1}}\n')
    spec = importlib.util.spec_from_file_location('safari', ROOT / 'scripts/build-safari-extension.py')
    safari = importlib.util.module_from_spec(spec); spec.loader.exec_module(safari)
    safari.install_app_icons(output, ROOT / 'components/apple/WalletApp/AppIcon.appiconset')
    common_info = {
        # Applies to this offline preview only. Reassess before adding crypto/signing.
        'ITSAppUsesNonExemptEncryption': False,
        'CFBundleDevelopmentRegion': '$(DEVELOPMENT_LANGUAGE)',
        'CFBundleExecutable': '$(EXECUTABLE_NAME)',
        'CFBundleIdentifier': '$(PRODUCT_BUNDLE_IDENTIFIER)',
        'CFBundleInfoDictionaryVersion': '6.0',
        'CFBundleName': '$(PRODUCT_NAME)',
        'CFBundleDisplayName': 'I-MortalWallet Preview',
        'CFBundlePackageType': 'APPL',
        'CFBundleShortVersionString': '$(MARKETING_VERSION)',
        'CFBundleVersion': '$(CURRENT_PROJECT_VERSION)',
    }
    ios_info = dict(common_info, LSRequiresIPhoneOS=True, UILaunchScreen={},
                    UISupportedInterfaceOrientations=['UIInterfaceOrientationPortrait',
                        'UIInterfaceOrientationPortraitUpsideDown',
                        'UIInterfaceOrientationLandscapeLeft', 'UIInterfaceOrientationLandscapeRight'])
    ios_info['UIApplicationSceneManifest'] = {'UIApplicationSupportsMultipleScenes': True, 'UISceneConfigurations': {}}
    mac_info = dict(common_info, LSApplicationCategoryType='public.app-category.finance',
                    NSHumanReadableCopyright='I-Mortal')
    for name, info in (('iOS', ios_info), ('macOS', mac_info)):
        (output / f'Info-{name}.plist').write_bytes(plistlib.dumps(info))
    (output / 'WalletPreview-macOS.entitlements').write_bytes(plistlib.dumps({'com.apple.security.app-sandbox': True}))
    project = output / 'I-MortalWalletPreview.xcodeproj'
    project.mkdir()
    objects = []
    def add(number, value):
        objects.append(f'{number:024X} = {{ {value} }};')
        return f'{number:024X}'
    def ref(number): return f'{number:024X}'
    add(1, 'isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = IMortalWalletApp.swift; sourceTree = "<group>";')
    add(2, 'isa = PBXFileReference; lastKnownFileType = folder; path = WalletPreview; sourceTree = "<group>";')
    add(3, 'isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = Assets.xcassets; sourceTree = "<group>";')
    targets = []
    for base, platform, sdk in ((100, 'macOS', 'macosx'), (200, 'iOS', 'iphoneos')):
        product = add(base, 'isa = PBXFileReference; explicitFileType = wrapper.application; path = "I-MortalWalletPreview.app"; sourceTree = BUILT_PRODUCTS_DIR;')
        source = add(base+1, f'isa = PBXBuildFile; fileRef = {ref(1)};')
        resource = add(base+2, f'isa = PBXBuildFile; fileRef = {ref(2)};')
        icon = add(base+3, f'isa = PBXBuildFile; fileRef = {ref(3)};')
        sources = add(base+4, f'isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ({source},); runOnlyForDeploymentPostprocessing = 0;')
        resources_phase = add(base+5, f'isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = ({resource}, {icon},); runOnlyForDeploymentPostprocessing = 0;')
        frameworks = add(base+6, 'isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0;')
        configs = []
        identity = 'Apple Development' if platform == 'iOS' else '-'
        team = f'DEVELOPMENT_TEAM = {apple_team_id};' if apple_team_id else ''
        distribution = 'ENABLE_APP_SANDBOX = YES; CODE_SIGN_ENTITLEMENTS = WalletPreview-macOS.entitlements;' if platform == 'macOS' else ''
        for offset, name in ((7, 'Debug'), (8, 'Release')):
            hardening = 'SWIFT_OPTIMIZATION_LEVEL = "-O"; SWIFT_COMPILATION_MODE = wholemodule; DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym"; STRIP_INSTALLED_PRODUCT = YES; STRIP_STYLE = "non-global"; STRIP_SWIFT_SYMBOLS = YES; COPY_PHASE_STRIP = YES; ENABLE_TESTABILITY = NO; GCC_SYMBOLS_PRIVATE_EXTERN = YES; DEAD_CODE_STRIPPING = YES;' if name == 'Release' else 'SWIFT_OPTIMIZATION_LEVEL = "-Onone";'
            configs.append(add(base+offset, f'isa = XCBuildConfiguration; name = {name}; buildSettings = {{ SDKROOT = {sdk}; IPHONEOS_DEPLOYMENT_TARGET = 15.0; MACOSX_DEPLOYMENT_TARGET = 12.0; SWIFT_VERSION = 5.0; ALWAYS_SEARCH_USER_PATHS = NO; GENERATE_INFOPLIST_FILE = NO; INFOPLIST_FILE = "Info-{platform}.plist"; {distribution} PRODUCT_BUNDLE_IDENTIFIER = com.imortal.wallet.preview; PRODUCT_NAME = I-MortalWalletPreview; ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon; CODE_SIGN_IDENTITY = "{identity}"; CODE_SIGN_STYLE = Automatic; {team} TARGETED_DEVICE_FAMILY = "1,2"; CURRENT_PROJECT_VERSION = 2; MARKETING_VERSION = 0.1; {hardening} }};'))
        config = add(base+9, f'isa = XCConfigurationList; buildConfigurations = ({", ".join(configs)},); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release;')
        target = add(base+10, f'isa = PBXNativeTarget; name = "I-MortalWalletPreview ({platform})"; productName = I-MortalWalletPreview; productReference = {product}; productType = "com.apple.product-type.application"; buildConfigurationList = {config}; buildPhases = ({sources},{frameworks},{resources_phase},); buildRules = (); dependencies = ();')
        targets.append(target)
    group = add(4, f'isa = PBXGroup; children = ({ref(1)},{ref(2)},{ref(3)},{ref(5)},); sourceTree = "<group>";')
    products = add(5, f'isa = PBXGroup; name = Products; children = ({ref(100)},{ref(200)},); sourceTree = "<group>";')
    add(6, 'isa = XCBuildConfiguration; name = Debug; buildSettings = {CLANG_ENABLE_MODULES = YES;};')
    add(7, 'isa = XCBuildConfiguration; name = Release; buildSettings = {CLANG_ENABLE_MODULES = YES;};')
    config = add(8, f'isa = XCConfigurationList; buildConfigurations = ({ref(6)},{ref(7)},); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release;')
    root = add(9, f'isa = PBXProject; attributes = {{ LastUpgradeCheck = 2630; }}; buildConfigurationList = {config}; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; hasScannedForEncodings = 0; knownRegions = (en,Base,); mainGroup = {group}; productRefGroup = {products}; projectDirPath = ""; projectRoot = ""; targets = ({", ".join(targets)},);')
    (project / 'project.pbxproj').write_text('// !$*UTF8*$!\n{archiveVersion = 1; classes = {}; objectVersion = 56; objects = {\n' + '\n'.join(objects) + f'\n}}; rootObject = {root};}}\n')
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--resources', type=Path, required=True)
    parser.add_argument("--apple-team-id", help="Public Apple Team ID for automatic signing; no certificate or secret")
    args = parser.parse_args()
    print(prepare(args.output, args.resources, args.apple_team_id))
