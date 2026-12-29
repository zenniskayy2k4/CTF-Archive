#!/usr/bin/env python3
"""POCTF The Consulting Room - CBC PKCS#7 padding oracle solver."""
import argparse
import re
import sys
import time
from urllib.parse import urljoin

import requests

BLOCK = 16


def discover(session, base_url):
    response = session.get(base_url, timeout=20)
    response.raise_for_status()
    html = response.text
    # Strip tags, but retain whitespace and contiguous hex sequences.
    visible = re.sub(r'<[^>]+>', ' ', html)
    visible = re.sub(r'&(?:nbsp|#160);', ' ', visible)
    tokens = re.findall(r'\bC-[A-Za-z0-9_-]{12,}\b', visible)
    candidates = re.findall(r'\b(?:[0-9a-fA-F]{32}){2,}\b', visible)
    candidates = [s for s in candidates if len(s) % 32 == 0]
    if not candidates:
        candidates = re.findall(r'\b[0-9a-fA-F]{64,}\b', html)
        candidates = [s for s in candidates if len(s) % 32 == 0]
    return (max(candidates, key=len) if candidates else None,
            tokens[0] if tokens else None)


class Oracle:
    def __init__(self, session, url, token, interval):
        self.session, self.url = session, url
        self.session.headers.update({
            'Authorization': 'Bearer ' + token,
            'Content-Type': 'application/json',
        })
        self.interval = interval
        self.next_at = 0
        self.calls = 0

    def __call__(self, data):
        while True:
            now = time.monotonic()
            if now < self.next_at:
                time.sleep(self.next_at - now)
            self.next_at = time.monotonic() + self.interval
            try:
                r = self.session.post(self.url, json={'record': data.hex()}, timeout=20)
            except requests.RequestException as e:
                print(f'  [!] Network error: {e}; retrying', file=sys.stderr)
                time.sleep(3)
                continue
            if r.status_code == 429:
                delay = float(r.headers.get('Retry-After', 65))
                print(f'  [!] Rate limited; sleeping {delay:.0f}s', file=sys.stderr)
                time.sleep(max(1, delay))
                continue
            if r.status_code in (401, 403):
                raise RuntimeError(f'Authentication failed ({r.status_code}): {r.text[:300]}')
            try:
                obj = r.json()
            except ValueError:
                raise RuntimeError(f'Unexpected HTTP {r.status_code}: {r.text[:300]}')
            if obj.get('padding') not in ('valid', 'invalid'):
                raise RuntimeError(f'Unexpected oracle response (HTTP {r.status_code}): {obj}')
            self.calls += 1
            return obj['padding'] == 'valid'


def recover_block(oracle, previous, current, index):
    intermediate = bytearray(BLOCK)
    plaintext = bytearray(BLOCK)
    # Using two blocks: forged IV || target block. IV may be anything.
    for pad in range(1, BLOCK + 1):
        pos = BLOCK - pad
        forged = bytearray(previous)
        for j in range(pos + 1, BLOCK):
            forged[j] = intermediate[j] ^ pad
        found = None
        for guess in range(256):
            forged[pos] = guess
            if not oracle(bytes(forged) + current):
                continue
            # For pad=1, exclude accidental success from an existing
            # longer valid PKCS#7 padding by changing adjacent byte.
            if pad == 1:
                verify = bytearray(forged)
                verify[pos - 1] ^= 1
                if not oracle(bytes(verify) + current):
                    continue
            found = guess
            break
        if found is None:
            raise RuntimeError(
                f'No padding candidate for block {index}, byte {pos}. '
                'Check whether the record is IV||CBC ciphertext and whether '
                'the endpoint accepts truncated two-block inputs.'
            )
        intermediate[pos] = found ^ pad
        plaintext[pos] = intermediate[pos] ^ previous[pos]
        print(f'  block {index}, byte {pos:2}: {plaintext[pos]:02x} '
              f'({chr(plaintext[pos]) if 32 <= plaintext[pos] < 127 else "."})', flush=True)
    return bytes(plaintext)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('url', help='Challenge page URL or site origin')
    p.add_argument('--token', help='Bearer token; auto-detected from challenge page by default')
    p.add_argument('--record', help='Encrypted record hex; auto-detected from page by default')
    p.add_argument('--interval', type=float, default=0.075,
                   help='Minimum seconds between calls (default 0.075 = 800/min)')
    a = p.parse_args()
    s = requests.Session()
    origin = a.url.rstrip('/') + '/'
    # Accept either challenge page path or website origin.
    if '/challenges/consulting-room' not in origin:
        page = urljoin(origin, '/challenges/consulting-room')
    else:
        page = origin.rstrip('/')
    record, token = a.record, a.token
    if not record or not token:
        auto_record, auto_token = discover(s, page)
        record = record or auto_record
        token = token or auto_token
    if not record or not token:
        raise SystemExit('Could not auto-detect record/token. Pass --record HEX --token TOKEN.')
    record = re.sub(r'\s+', '', record)
    if not re.fullmatch(r'[0-9a-fA-F]+', record) or len(record) % 32:
        raise SystemExit('Ciphertext must be complete hex in multiples of 16 bytes.')
    chunks = [bytes.fromhex(record)[i:i+BLOCK] for i in range(0, len(record)//2, BLOCK)]
    if len(chunks) < 2:
        raise SystemExit('Need IV plus at least one ciphertext block.')
    endpoint = urljoin(page + '/', '/challenges/consulting-room/oracle')
    oracle = Oracle(s, endpoint, token, a.interval)
    print(f'[*] Page: {page}')
    print(f'[*] Oracle: {endpoint}')
    print(f'[*] Record: {len(chunks)} blocks (assuming IV + {len(chunks)-1} ciphertext blocks)')
    print(f'[*] Bearer token: {token[:6]}...')
    print(f'[*] Original record valid padding: {oracle(bytes.fromhex(record))}')
    result = bytearray()
    for i in range(1, len(chunks)):
        print(f'[*] Recovering block {i}/{len(chunks)-1}', flush=True)
        result.extend(recover_block(oracle, chunks[i-1], chunks[i], i))
        print(f'[+] Recovered so far: {result!r}', flush=True)
    plain = bytes(result)
    if plain and 1 <= plain[-1] <= BLOCK and plain.endswith(bytes([plain[-1]]) * plain[-1]):
        plain = plain[:-plain[-1]]
    print('\n[+] PLAINTEXT:', repr(plain))
    print('[+] TEXT:', plain.decode('utf-8', errors='replace'))
    print('[+] ORACLE CALLS:', oracle.calls)
    flags = re.findall(rb'POCTF\{[^}]+\}', plain)
    for flag in flags:
        print('[+] FLAG:', flag.decode())

if __name__ == '__main__':
    main()
