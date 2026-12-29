#!/usr/bin/env python3
import asyncio
import hashlib
import itertools
import json
import sys
from urllib.parse import urlparse, urlunparse

try:
    import websockets
except ImportError:
    print('Missing dependency: pip install websockets', file=sys.stderr)
    raise

BAD_SID = '00000000-0000-0000-0000-000000000000'


def normalize_ws_url(target: str) -> str:
    target = target.strip()
    if target.startswith(('ws://', 'wss://')):
        return target if urlparse(target).path else target.rstrip('/') + '/ws'

    if '://' not in target:
        # Most CTF hosted web challenges are HTTPS. Use ws:// for local testing.
        if target.startswith(('localhost', '127.0.0.1', '0.0.0.0')):
            target = 'http://' + target
        else:
            target = 'https://' + target

    u = urlparse(target)
    scheme = 'wss' if u.scheme == 'https' else 'ws'
    path = u.path.rstrip('/')
    if not path or path in ('/', '/index.html'):
        path = '/ws'
    elif not path.endswith('/ws'):
        path += '/ws'
    return urlunparse((scheme, u.netloc, path, '', '', ''))


def build_hash_table(symbols):
    emojis = [s['emoji'] for s in symbols]
    payouts = {s['emoji']: int(s['payout']) for s in symbols}
    table = {}
    for combo in itertools.product(emojis, repeat=3):
        h = hashlib.sha1(''.join(combo).encode('utf-8')).hexdigest()
        win = payouts[combo[0]] if combo[0] == combo[1] == combo[2] else 0
        table[h] = (combo, win)
    return table


async def solve(target: str):
    url = normalize_ws_url(target)
    print(f'[+] connecting to {url}')

    async with websockets.connect(url) as ws:
        state = json.loads(await ws.recv())
        if state.get('type') != 'state':
            raise RuntimeError(f'Expected state message, got: {state}')

        table = build_hash_table(state['symbols'])
        next_spin = state['next']
        cash = int(state['cash'])
        flag_cost = int(state['flagCost'])
        streak = int(state['streak'])
        tries = wins = discards = 0

        print(f'[+] cash=${cash}, flag costs=${flag_cost}')
        print('[+] only playing hashes that decode to a winning triple; discarding the rest for free')

        while True:
            tries += 1
            predicted = table.get(next_spin['hash'])
            if predicted is None:
                print(f"[!] unknown hash {next_spin['hash']}, discarding")
                await ws.send(json.dumps({'type': 'spin', 'sid': BAD_SID}))
            else:
                combo, base_win = predicted
                if base_win > 0:
                    print(f"[+] win candidate #{wins+1}: {''.join(combo)} base=${base_win} sid={next_spin['sid']}")
                    await ws.send(json.dumps({'type': 'spin', 'sid': next_spin['sid']}))
                else:
                    discards += 1
                    await ws.send(json.dumps({'type': 'spin', 'sid': BAD_SID}))

            resp = json.loads(await ws.recv())

            if resp.get('type') == 'spin' and resp.get('status') == 'discarded':
                next_spin = resp['next']
                continue

            if resp.get('type') == 'spin' and resp.get('status') == 'revealed':
                r = resp['result']
                cash = int(resp['cash'])
                streak = int(resp['streak'])
                wins += 1 if int(r['win']) > 0 else 0
                print(f"    revealed={''.join(r['symbols'])} paid=${r['win']} cash=${cash} streak={streak} discards={discards}")

                if cash >= flag_cost:
                    print('[+] enough cash, redeeming flag...')
                    await ws.send(json.dumps({'type': 'redeem'}))
                    flag_resp = json.loads(await ws.recv())
                    print(json.dumps(flag_resp, ensure_ascii=False, indent=2))
                    return flag_resp

                next_spin = resp['next']
                continue

            if resp.get('type') == 'error':
                raise RuntimeError(resp.get('message', resp))

            print(f'[?] unexpected response: {resp}')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        print(f'Usage: {sys.argv[0]} <host-or-url>')
        print(f'Example local: {sys.argv[0]} http://127.0.0.1:3000')
        print(f'Example remote: {sys.argv[0]} https://fair-gambling-xxxx.challs.brunnerne.xyz')
        raise SystemExit(1)
    asyncio.run(solve(sys.argv[1]))
