"""Offline fixture for the Node client and actual anchored Python gateway."""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_history_manifest_records import CALLER, HistoryManifestRecordsTests
from imortal_custody.common import CustodyDenied
from imortal_custody.history_native_gateway import HistoryNativeGateway


def main():
    fixture = HistoryManifestRecordsTests()
    seen = set()

    def authorize(owner, *, scope, operation, nonce, request_digest):
        if owner != CALLER or nonce in seen:
            return False
        seen.add(nonce)
        return True

    def current():
        return True

    try:
        fixture.setUp()
        gateway = HistoryNativeGateway(chunks=fixture.chunks, manifests=fixture.port, authorize_request=authorize)
        for raw in iter(lambda: sys.stdin.buffer.readline(49154), b''):
            if not raw.endswith(b'\n') or len(raw) > 49153:
                raise ValueError('fixture input limit')
            try:
                reply = gateway.exchange(raw[:-1].decode('utf-8'), authenticated_owner=CALLER,
                                         channel_current=current)
            except CustodyDenied:
                reply = json.dumps('DENIED')
            print(reply, flush=True)
    finally:
        fixture.doCleanups()


if __name__ == '__main__':
    main()
