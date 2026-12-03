#!/bin/sh
printf '%s\n' 'I_Mortal_PREBUILD_SECURITY_DENIED'
exit 1
# Xcode Cloud source/software preparation only. No keys, publishing or activation.
set -eu
umask 077
if [ "$(uname -s)" != "Darwin" ]; then
    printf '%s\n' 'APPLE_SDK_REQUIRED'
    exit 2
fi
SCRIPT_DIRECTORY=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
PROJECT_DIRECTORY=$(CDPATH= cd -- "$SCRIPT_DIRECTORY/../../../.." && pwd)
test -f "$PROJECT_DIRECTORY/scripts/apple-native-ci.py"
python3 "$PROJECT_DIRECTORY/components/apple/DeviceTestApp/check-preparation.py"
REPORT_DIRECTORY=$(mktemp -d "${TMPDIR:-/tmp}/imortal-xcode-cloud.XXXXXX")
python3 "$PROJECT_DIRECTORY/scripts/apple-native-ci.py" --phase macos --report "$REPORT_DIRECTORY/software-checks.json"
# Configure iOS simulator/device build actions in Xcode Cloud separately.
# This diagnostic scheme is not a funded wallet or production distribution app.
