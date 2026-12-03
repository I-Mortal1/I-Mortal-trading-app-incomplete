"""Fixture-only cutover while a public history page is being staged."""

from copy import deepcopy
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_history_admission_cutover import NEW, OLD, SelectionCheckpoint
from test_history_manifest_records import CALLER, HistoryManifestRecordsTests
from imortal_custody.common import CustodyDenied
from imortal_custody.history_admission_cutover import AnchoredHistoryAdmissionCutover
from imortal_custody.history_delivery_ledger import HistoryDeliveryLedger
from imortal_custody.history_dispatch_drain import HistoryDispatchDrain
from imortal_custody.history_native_gateway import HistoryNativeGateway
from imortal_custody.journal import AuthorizationJournal


def main():
    fixture = HistoryManifestRecordsTests()
    selection = {'generation': 1, 'activeStream': OLD, 'retired': []}

    def read_selection():
        return deepcopy(selection)

    def verify(binding):
        return {'bindingDigest': binding, 'issuedAt': 98, 'expiresAt': 130}

    def clock():
        return 100

    def current():
        return True

    def deliver(reply, expected):
        print(reply, flush=True)
        acknowledgement = sys.stdin.buffer.readline(66)
        if len(acknowledgement) != 65 or not acknowledgement.endswith(b'\n'):
            raise ValueError('fixture acknowledgement limit')
        return acknowledgement[:-1].decode('ascii')

    def gateway(active, retired, deliveries):
        admission = AnchoredHistoryAdmissionCutover(
            selection=selection, read_selection=read_selection, active=active, retired=retired,
            verify=verify, clock=clock, max_events=512,
        )
        native = HistoryNativeGateway(chunks=fixture.chunks, manifests=fixture.port,
                                      authorize_request=admission.authorize_request)
        return HistoryDispatchDrain(gateway=native, journal=active, deliveries=deliveries)

    def delivery_store(replay, stream):
        anchor = SelectionCheckpoint(stream)
        journal = AuthorizationJournal(fixture.directory / (stream[0] + '-delivery.sqlite'),
                                       stream=stream, anchor=anchor, bootstrap=True)
        fixture.addCleanup(journal.close)
        return HistoryDeliveryLedger(journal=journal, stream=stream, replay_stream=replay, max_replies=512), anchor

    try:
        fixture.setUp()
        old_anchor, new_anchor = SelectionCheckpoint(OLD), SelectionCheckpoint(NEW)
        old = AuthorizationJournal(fixture.directory / 'old.sqlite', stream=OLD, anchor=old_anchor, bootstrap=True)
        fixture.addCleanup(old.close)
        new = AuthorizationJournal(fixture.directory / 'new.sqlite', stream=NEW, anchor=new_anchor, bootstrap=True)
        fixture.addCleanup(new.close)
        old_delivery, old_delivery_anchor = delivery_store(OLD, 'b' * 64)
        new_delivery, new_delivery_anchor = delivery_store(NEW, 'c' * 64)
        exchange = gateway(old, (), old_delivery)
        for raw in iter(lambda: sys.stdin.buffer.readline(49154), b''):
            if not raw.endswith(b'\n') or len(raw) > 49153:
                raise ValueError('fixture input limit')
            try:
                exchange.dispatch(raw[:-1].decode('utf-8'), authenticated_owner=CALLER,
                                  channel_current=current, deliver=deliver)
            except CustodyDenied:
                print(json.dumps('DENIED'), flush=True)
            if selection['generation'] == 1 and old_anchor.current['sequence'] == 8:
                # The synchronous fixture has finished the last old request.
                exchange.begin_drain(NEW, authorize=lambda _: True)
                checkpoint = exchange.retire(
                    expected_sequence=8,
                    expected_head=old_anchor.current['head'], authorize=lambda _: True,
                )
                selection = dict(generation=2, activeStream=NEW, retired=[checkpoint])
                exchange = gateway(new, (old,), new_delivery)
        if old_anchor.current['sequence'] != 9 or new_anchor.current['sequence'] < 10:
            raise ValueError('fixture cutover was not exercised')
        if old_delivery_anchor.current['sequence'] != 16 or new_delivery_anchor.current['sequence'] < 20:
            raise ValueError('fixture delivery evidence was not exercised')
    finally:
        fixture.doCleanups()


if __name__ == '__main__':
    main()
