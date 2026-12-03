#!/usr/bin/env python3
"""I_Mortal plaintext credential check retired; protected channel required.

No credentials are requested, read, saved or forwarded. No provider request is
sent. This fixed operator denial is not an app/model capability.
"""
import sys

def main():
    print('PROTECTED_CREDENTIAL_ENROLLMENT_REQUIRED; legacy plaintext credential paths are disabled.',file=sys.stderr)
    return 78

if __name__ == '__main__':
    raise SystemExit(main())
