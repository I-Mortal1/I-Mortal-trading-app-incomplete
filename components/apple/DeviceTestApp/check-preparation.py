#!/usr/bin/env python3
"""Offline structure/boundary checks; not a Swift compiler or device test."""
import plistlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path

root = Path(__file__).resolve().parent
info = plistlib.loads((root / 'Info.plist').read_bytes())
assert info['NSFaceIDUsageDescription']
assert 'NSAppTransportSecurity' not in info, 'No transport-security exception permitted'
project = (root / 'IMortalDeviceTest.xcodeproj/project.pbxproj').read_text()
ids = re.findall(r'^ (A[0-9A-F]{23}) = ', project, flags=re.M)
assert len(ids) == len(set(ids)), 'Duplicate Xcode object ID'
references = set(re.findall(r'\bA[0-9A-F]{23}\b', project))
assert references == set(ids), 'Unresolved Xcode object reference'
scheme=ET.parse(root/'IMortalDeviceTest.xcodeproj/xcshareddata/xcschemes/IMortalDeviceTest.xcscheme').getroot()
assert scheme.find('ArchiveAction').attrib['buildConfiguration']=='Release'
for buildable in scheme.findall('.//BuildableReference'):
    assert buildable.attrib['BlueprintIdentifier']=='A00000000000000000000004'
    assert buildable.attrib['ReferencedContainer']=='container:IMortalDeviceTest.xcodeproj'
assert 'baseConfigurationReference = A00000000000000000000016' in project
assert 'path = "../BrandAssets.xcassets"' in project
assert project.count('ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon') == 2
assert (root.parent/'BrandAssets.xcassets/AppIcon.appiconset/Contents.json').is_file()
assert '#include "../ReleaseHardening.xcconfig"' in (root/'Release.xcconfig').read_text()
assert (root/'ci_scripts/ci_post_clone.sh').is_file()
for path in re.findall(r'path = ([A-Za-z][A-Za-z0-9.]+); sourceTree = "<group>";', project):
    assert (root / path).is_file(), f'Missing project input {path}'
source = (root / 'IMortalDeviceTestApp.swift').read_text()
for operation in ('SecKeyCreateRandomKey', 'SecItemCopyMatching', 'URLSession',
                  'createForAuthorizedRegistration', 'SecKeyCreateSignature'):
    assert operation not in source, f'Diagnostic must not perform {operation}'
assert 'if phase == .background { diagnostic.cancel() }' in source
assert '.onDisappear { diagnostic.cancel() }' in source
assert 'self.generation == started' in source
assert 'let context = self.pendingContext else { return }' in source
reply = source.split('context.evaluatePolicy(', 1)[1]
assert reply.index('Task { @MainActor in') < reply.index('let context = self.pendingContext')
cancel = source.split('func cancel() {', 1)[1].split('func inspect()', 1)[0]
assert cancel.index('generation += 1') < cancel.index('context?.invalidate()')
print('iOS static project and diagnostic boundary checks passed.')
print('Swift compilation, biometric lifecycle and device installation remain unverified.')
