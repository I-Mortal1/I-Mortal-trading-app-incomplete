#!/usr/bin/env python3
import argparse,importlib.util,json
from pathlib import Path

def main():
    p=argparse.ArgumentParser(description='Transform a fresh managed publish before signing/measurement.');p.add_argument('--publish-root',type=Path,required=True);p.add_argument('--profile',choices=['authentication-host','desktop','core'],required=True);p.add_argument('--tool',type=Path,required=True);p.add_argument('--tool-sha256',required=True);p.add_argument('--framework',type=Path,required=True);p.add_argument('--private-base',type=Path,required=True);p.add_argument('--additional-framework',type=Path);a=p.parse_args()
    spec=importlib.util.spec_from_file_location('managed_publish',Path(__file__).with_name('publish_managed.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    print(json.dumps(m.transform(a.publish_root,a.profile,a.tool,a.framework,a.private_base,a.additional_framework,a.tool_sha256)))
if __name__=='__main__':
    try:main()
    except ValueError as error:raise SystemExit(str(error)) from None
    except Exception:raise SystemExit('MANAGED_PUBLISH_HARDENING_FAILED') from None

