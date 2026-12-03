"""Disposable local interoperability fixture for the actual Node and Python codecs."""

import os
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory

from imortal_custody.common import CustodyDenied, strict_json
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.operation_authority import UserOperationAuthority
from imortal_custody.zksync_v3_quote_authority import ZksyncV3QuoteReviewAuthority, describe_review_resource
from imortal_custody.zksync_v3_quote_authority_protocol import (
    ZksyncV3QuoteAuthorityProtocol, encode_review_authority_frame, read_review_authority_frame,
)
from test_zksync_v3_quote_authority import Anchor, FixtureRoot


def run():
    scope = {'operationId': '1' * 64, 'peerIds': ['2' * 64, '3' * 64],
             'planSha256': '1e781b2872957ba62263a490b0cd8525a90520cf39560bc69e6ae4632f591f2d'}
    root = Path(__file__).resolve().parents[3]
    with TemporaryDirectory(prefix='zksync-authority-interop-') as folder:
        journal = AuthorizationJournal(Path(folder) / 'review.sqlite', stream='6' * 64,
                                       anchor=Anchor(), bootstrap=True)
        try:
            authority = UserOperationAuthority(journal=journal, root_verifier=FixtureRoot(),
                                               policy_digest='7' * 64, clock=lambda: 100)
            challenge = authority.issue(
                subject={f'{name}_ref': '4' * 64 for name in ('account', 'device', 'session', 'grant')},
                operation='egress.request', resource_digest=describe_review_resource(scope),
                workload_digest='5' * 64, policy_revision=1, grant_revision=1,
            )
            adapter = ZksyncV3QuoteReviewAuthority(authority=authority, scope=scope, challenge=challenge,
                                                  root_receipt={'fixture': True})
            channel = object()
            protocol = ZksyncV3QuoteAuthorityProtocol(authority=adapter, channel=channel,
                                                      authorize_channel=lambda peer, _: peer is channel)
            argv = [
                '/usr/bin/node', '--permission', '--allow-fs-read=/input',
                '--require', str(root / 'artifacts/I_Mortal-zksync-quote-offline-preload-20261201.cjs'),
                str(root / 'components/local-trading-agent/tests/I_Mortal-zksync-v3-authority-stdio.fixture.mjs'),
            ]
            with Popen(argv, stdin=PIPE, stdout=PIPE, bufsize=0) as child, DefaultSelector() as selector:
                fd = child.stdout.fileno()
                selector.register(fd, EVENT_READ)

                def read_owned(size):
                    if not selector.select(timeout=3):
                        raise RuntimeError('Node fixture timed out')
                    return os.read(fd, size)

                try:
                    for action, denied in (('consume', False), ('current', False),
                                           ('complete', False), ('current', True)):
                        request = read_review_authority_frame(read_owned)
                        if strict_json(request)['action'] != action:
                            raise RuntimeError('Unexpected fixture action')
                        try:
                            reply = protocol.handle_wire(request, channel=channel)
                        except CustodyDenied:
                            if not denied:
                                raise
                            reply = b'-'
                        else:
                            if denied:
                                raise RuntimeError('Completed claim unexpectedly remained current')
                        frame = encode_review_authority_frame(reply)
                        if child.stdin.write(frame) != len(frame):
                            raise RuntimeError('Incomplete fixture write')
                    child.stdin.close()
                    if child.wait(timeout=3) != 0 or child.stdout.read(1):
                        raise RuntimeError('Node fixture returned an unexpected result')
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=3)
            stored = journal.current(challenge['request_id'])
            if (stored['state'], stored['signature_digest']) != ('signed', '9' * 64):
                raise RuntimeError('Completion digest was not persisted')
        finally:
            journal.close()
    print('Node/Python authority byte exchange verified')


if __name__ == '__main__':
    run()
