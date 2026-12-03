"""Offline native gateway with an actual separate replay journal."""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_history_manifest_records import CALLER, HistoryManifestRecordsTests
from test_history_request_admission import REPLAY_STREAM, ReplayCheckpoint
from imortal_custody.common import CustodyDenied
from imortal_custody.history_native_gateway import HistoryNativeGateway
from imortal_custody.history_request_admission import AnchoredHistoryRequestAdmission
from imortal_custody.journal import AuthorizationJournal


def main():
    fixture = HistoryManifestRecordsTests()

    def verify(binding):
        return {'bindingDigest': binding, 'issuedAt': 98, 'expiresAt': 130}

    def clock():
        return 100

    def current():
        return True

    try:
        fixture.setUp()
        replay = ReplayCheckpoint()
        journal = AuthorizationJournal(fixture.directory / 'replay.sqlite', stream=REPLAY_STREAM,
                                       anchor=replay, bootstrap=True)
        fixture.addCleanup(journal.close)
        admission = AnchoredHistoryRequestAdmission(journal=journal, expected_stream=REPLAY_STREAM,
                                                    verify=verify, clock=clock, max_events=512)
        gateway = HistoryNativeGateway(chunks=fixture.chunks, manifests=fixture.port,
                                       authorize_request=admission.authorize_request)
        for raw in iter(lambda: sys.stdin.buffer.readline(49154), b''):
            if not raw.endswith(b'\n') or len(raw) > 49153:
                raise ValueError('fixture input limit')
            try:
                reply = gateway.exchange(raw[:-1].decode('utf-8'), authenticated_owner=CALLER,
                                         channel_current=current)
            except CustodyDenied:
                reply = json.dumps('DENIED')
            print(reply, flush=True)
        if replay.current['sequence'] < 10:
            raise ValueError('fixture replay journal was not exercised')
    finally:
        fixture.doCleanups()


if __name__ == '__main__':
    main()
