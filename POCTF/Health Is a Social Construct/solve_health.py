#!/usr/bin/env python3
"""POCTF 2026 GH002 - team-specific flag collector.

Reproduces the game client's authenticated session/tick protocol.
Place this script beside game.token and team.key or use --credentials.
"""
import argparse
import hashlib
import hmac
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

CHALLENGE_ID = 48
BASE_URL = 'https://pointeroverflowctf.com'


def call_api(method, path, headers, payload=None):
    body = None if payload is None else json.dumps(payload, separators=(',', ':')).encode('utf-8')
    req = urllib.request.Request(BASE_URL + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            return res.status, json.loads(res.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode('utf-8', 'replace')
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {'error': raw[:300]}


def main():
    parser = argparse.ArgumentParser(description='Solve POCTF 2026 GH002')
    parser.add_argument('--credentials', type=Path, default=Path(__file__).resolve().parent,
                        help='Folder containing game.token and team.key')
    parser.add_argument('--duration', type=int, default=600,
                        help='Maximum time in seconds (default: 600)')
    parser.add_argument('--interval', type=float, default=2.7,
                        help='Seconds between ticks (original game: 2.5)')
    parser.add_argument('--check-every', type=int, default=5,
                        help='Attempt completion after every N successful ticks')
    args = parser.parse_args()
    folder = args.credentials
    token = (folder / 'game.token').read_text(encoding='utf-8').strip()
    key = (folder / 'team.key').read_text(encoding='utf-8').strip()
    if not token or not key:
        sys.exit('Missing or empty credentials.')
    headers = {
        'X-POCTF-GAME-TOKEN': token,
        'X-POCTF-TEAM-KEY': key,
    }
    print('[*] Requesting team session...')
    code, data = call_api('GET', f'/api/challenges/{CHALLENGE_ID}/instance', headers)
    if code != 200 or not isinstance(data, dict) or not data.get('nonce'):
        sys.exit(f'[-] Session failed (HTTP {code}): {data}')
    nonce = str(data['nonce'])
    headers['X-POCTF-CHALLENGE-NONCE'] = nonce
    headers['Content-Type'] = 'application/json'
    print('[+] Authenticated (team-specific session received).')

    seq = 0
    started = time.monotonic()
    last_tick = started
    while time.monotonic() - started < args.duration:
        elapsed = time.monotonic() - last_tick
        if elapsed < args.interval:
            time.sleep(args.interval - elapsed)
        next_seq = seq + 1
        msg = f'tick:{CHALLENGE_ID}:{nonce}:{next_seq}'.encode('utf-8')
        signature = hmac.new(key.encode('utf-8'), msg, hashlib.sha256).hexdigest()
        try:
            code, data = call_api('POST', f'/api/challenges/{CHALLENGE_ID}/tick', headers,
                                  {'seq': next_seq, 'hmac': signature})
        except (TimeoutError, OSError) as exc:
            print(f'[!] Tick connection failed: {exc}; retrying sequence {next_seq}')
            last_tick = time.monotonic()
            continue
        last_tick = time.monotonic()
        if code == 429:
            print(f'[*] Tick rate-limited; retrying #{next_seq}')
            continue
        if code != 200:
            print(f'[-] Tick #{next_seq} rejected (HTTP {code}): {data}')
            if code in (401, 403, 404):
                sys.exit('Cannot proceed with this session.')
            continue
        seq = next_seq
        print(f'[+] Tick {seq} accepted')
        if seq % args.check_every:
            continue

        try:
            code, data = call_api('POST', f'/api/challenges/{CHALLENGE_ID}/complete', headers, {})
        except (TimeoutError, OSError) as exc:
            print(f'[!] Completion connection failed: {exc}')
            continue
        if code == 200 and isinstance(data, dict) and isinstance(data.get('marker'), str):
            print('\n' + '=' * 72)
            print('FLAG:', data['marker'])
            print('=' * 72)
            (folder / 'flag.txt').write_text(data['marker'] + '\n', encoding='utf-8')
            print('[+] Saved flag.txt')
            return
        print(f'[*] Completion not available yet (HTTP {code}): {data}')
        if code in (401, 403, 404):
            sys.exit('Server denied completion; check credentials or challenge status.')
    sys.exit('[-] Timed out without a flag. The server may require actual gameplay or more ticks.')


if __name__ == '__main__':
    main()
