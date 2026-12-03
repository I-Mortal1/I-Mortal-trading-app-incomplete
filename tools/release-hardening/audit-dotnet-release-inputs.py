#!/usr/bin/env python3
"""Called by ReleaseHardening.props; no signing, deployment or key access."""
import argparse,importlib.util,json
from pathlib import Path

def main():
    parser=argparse.ArgumentParser(description=__doc__);mode=parser.add_mutually_exclusive_group(required=True);mode.add_argument('--manifest',type=Path);mode.add_argument('--publish-directory',type=Path);args=parser.parse_args()
    spec=importlib.util.spec_from_file_location('dotnet_release_guard',Path(__file__).with_name('dotnet_release_inputs.py'));module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    result=module.audit_sources(args.manifest) if args.manifest else module.audit_publish(args.publish_directory)
    print(json.dumps({k:v for k,v in result.items() if 'hash' not in k}))

if __name__=='__main__':
    try:main()
    except ValueError as error:raise SystemExit(str(error)) from None
    except Exception:raise SystemExit('DOTNET_RELEASE_CONTENT_CHECK_FAILED') from None
