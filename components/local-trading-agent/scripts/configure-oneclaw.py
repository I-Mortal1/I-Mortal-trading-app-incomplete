"""I_Mortal retired operator setup; protected enrollment is required.

No credential readers, provider clients, storage writers or importable setup
helpers remain. This compatibility command cannot enroll or activate accounts.
"""
import json
import sys


def main(argv=None):
    print(json.dumps({'status': 'PROTECTED_PROVIDER_ENROLLMENT_REQUIRED',
                      'nativeActivated': False, 'canTrade': False}))
    return 2


if __name__ == '__main__':
    sys.exit(main())
