"""I_Mortal retired rented-Mac helper; no host writes or execution ports.

All legacy diagnostic/build modes are retired. A separate authenticated,
exactly scoped and admitted workflow is required; command flags confer no trust.
"""


def main(*args, **kwargs):
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')


if __name__ == '__main__':
    main()
