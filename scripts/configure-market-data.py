#!/usr/bin/env python3
"""I_Mortal legacy plaintext enrollment retired; protected admission required.

No credentials are requested, read, saved or forwarded. Existing settings are
not inspected or deleted. This operator stub is not an app/model capability.
"""
import sys

def main():
    print('PROTECTED_CREDENTIAL_ENROLLMENT_REQUIRED; legacy plaintext credential paths are disabled.',file=sys.stderr)
    return 78

if __name__ == '__main__':
    raise SystemExit(main())
