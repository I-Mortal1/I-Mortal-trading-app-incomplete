"""Run two independently owned Node journal fixtures against disposable SQLite."""

import os
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory


def read_line(child):
    with DefaultSelector() as selector:
        selector.register(child.stdout.fileno(), EVENT_READ)
        if not selector.select(timeout=5):
            raise RuntimeError('Manual wallet fixture timed out')
        value = os.read(child.stdout.fileno(), 65)
    if not value.endswith(b'\n') or b'\n' in value[:-1]:
        raise RuntimeError('Invalid manual wallet fixture output')
    return value[:-1]


def run(scenario):
    root = Path(__file__).resolve().parents[3]
    with TemporaryDirectory(prefix='manual-wallet-concurrency-') as folder:
        children = []
        try:
            for role in ('a', 'b'):
                child = Popen([
                    '/usr/bin/node', '--permission', '--allow-fs-read=/input', f'--allow-fs-read={folder}',
                    f'--allow-fs-write={folder}',
                    '--require', str(root / 'artifacts/I_Mortal-zksync-quote-offline-preload-20261201.cjs'),
                    str(root / 'components/local-trading-agent/tests/I_Mortal-manual-wallet-concurrency.fixture.mjs'),
                    str(Path(folder) / 'wallet.sqlite'), role, scenario,
                ], stdin=PIPE, stdout=PIPE, bufsize=0)
                children.append(child)
                if read_line(child) != b'ready':
                    raise RuntimeError('Manual wallet fixture did not start')
            for child in children:
                child.stdin.write(b'reserve\n')
            results = sorted(read_line(child) for child in children)
            expected = [b'reserved', b'reserved'] if scenario == 'separate' else [b'denied', b'reserved']
            if results != expected:
                raise RuntimeError('Unexpected reservation results')
            for child in children:
                child.stdin.write(b'verify\n')
            for child in children:
                if read_line(child) != b'verified':
                    raise RuntimeError('Manual wallet fixture did not verify')
                child.stdin.close()
                if child.wait(timeout=5) != 0 or child.stdout.read(1):
                    raise RuntimeError('Manual wallet fixture failed')
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                if not child.stdin.closed:
                    child.stdin.close()
                child.stdout.close()
    print(f'Manual wallet concurrency verified: {scenario}')


if __name__ == '__main__':
    run('separate')
    run('shared')
