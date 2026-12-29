#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import html
import json
import re
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Iterable

try:
    from Crypto.Cipher import AES as _PyCryptoAES
    def _aes_ecb_decrypt(key: bytes, raw: bytes) -> bytes:
        return _PyCryptoAES.new(key, _PyCryptoAES.MODE_ECB).decrypt(raw)
except ImportError:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    def _aes_ecb_decrypt(key: bytes, raw: bytes) -> bytes:
        dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return dec.update(raw) + dec.finalize()

C2_URL = "https://www.facebook.com/people/Lmao/61578659439516/"
STATIC_KEY = bytes.fromhex("8c36972db0d99c93a3bc129711e1d5f55e10224e1c871d21f5b733bc27f859fa")
# recovered from the first Wayback command: start <hex-key>
KNOWN_DYNAMIC_KEY = bytes.fromhex("28b4ae0cb859f452d4bc5e78def99e4d23464e45e58a5e752cea4f4ed5eede2d")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126 Safari/537.36"

@dataclass(frozen=True)
class Candidate:
    source: str
    text: str


def fetch_text(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    return raw.decode("utf-8", "ignore")


def cdx_timestamps() -> list[str]:
    api = (
        "https://web.archive.org/cdx?"
        + urllib.parse.urlencode(
            {
                "url": C2_URL,
                "output": "json",
                "fl": "timestamp,statuscode,mimetype,digest",
                "filter": "statuscode:200",
            }
        )
    )
    data = json.loads(fetch_text(api))
    if not data or len(data) == 1:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for row in data[1:]:
        ts = row[0]
        if ts not in seen:
            seen.add(ts)
            out.append(ts)
    return out


def normalize_page_text(s: str) -> str:
    # Wayback/Facebook embeds JSON/HTML entities. Keep this conservative.
    s = html.unescape(s)
    s = s.replace("\\/", "/")
    s = s.replace("\\u002F", "/").replace("\\u003D", "=")
    s = s.replace("\\u002B", "+")
    return s


def extract_b64_candidates(page: str, source: str) -> list[Candidate]:
    page = normalize_page_text(page)
    vals: set[str] = set()

    # Most C2 values are ordinary base64 and around 88 chars, but keep a wider net.
    for m in re.finditer(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,512}={0,2}(?![A-Za-z0-9+/])", page):
        vals.add(m.group(0))

    # Sometimes the value appears escaped inside JSON near text/best_description fields.
    for key in ("best_description", "text", "Intro"):
        idx = page.find(key)
        if idx >= 0:
            window = page[max(0, idx - 2000): idx + 3000]
            for m in re.finditer(r"[A-Za-z0-9+/]{40,512}={0,2}", window):
                vals.add(m.group(0))

    # Filter to base64 that decodes to an AES block count and is not absurdly large.
    out: list[Candidate] = []
    for v in sorted(vals, key=len):
        try:
            raw = base64.b64decode(v + "=" * ((4 - len(v) % 4) % 4), validate=True)
        except Exception:
            continue
        if 16 <= len(raw) <= 4096 and len(raw) % 16 == 0:
            out.append(Candidate(source, v))
    return out


def decrypt_ecb(key: bytes, raw: bytes) -> bytes:
    return _aes_ecb_decrypt(key, raw)


def strip_padding(pt: bytes) -> bytes:
    pt = pt.rstrip(b"\x00")
    if pt:
        n = pt[-1]
        if 1 <= n <= 16 and pt.endswith(bytes([n]) * n):
            pt = pt[:-n]
    return pt


def printable_score(bs: bytes) -> float:
    if not bs:
        return 0.0
    good = sum((32 <= b <= 126) or b in (9, 10, 13) for b in bs)
    return good / len(bs)


def try_decrypt(candidate: Candidate, key_name: str, key: bytes) -> str | None:
    s = candidate.text.strip()
    try:
        raw = base64.b64decode(s + "=" * ((4 - len(s) % 4) % 4), validate=True)
    except Exception:
        return None
    if len(raw) % 16:
        return None
    pt = strip_padding(decrypt_ecb(key, raw))
    if printable_score(pt) < 0.92:
        return None
    text = pt.decode("utf-8", "replace")
    # Keep likely commands/noise only.
    command_words = ("start ", "capture", "killswitch", "exec", "message", "sleep", "ping", "http", "CSCV")
    if not any(w in text for w in command_words):
        return None
    return f"{candidate.source}\t{key_name}\t{text}"


def gather_online() -> list[Candidate]:
    ts_list = cdx_timestamps()
    print(f"[+] CDX timestamps: {len(ts_list)}")
    all_candidates: list[Candidate] = []
    for ts in ts_list:
        urls = [
            f"https://web.archive.org/web/{ts}id_/{C2_URL}",
            f"https://web.archive.org/web/{ts}/{C2_URL}",
        ]
        got_any = False
        for u in urls:
            try:
                page = fetch_text(u)
            except Exception as e:
                print(f"[!] fetch failed {ts}: {e}", file=sys.stderr)
                continue
            cands = extract_b64_candidates(page, ts)
            if cands:
                got_any = True
                all_candidates.extend(cands)
                print(f"[+] {ts}: {len(cands)} candidate base64 strings")
                break
        if not got_any:
            print(f"[-] {ts}: no candidate found")
    return all_candidates


def unique_candidates(cands: Iterable[Candidate]) -> list[Candidate]:
    seen: set[tuple[str, str]] = set()
    out: list[Candidate] = []
    for c in cands:
        key = (c.source, c.text)
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Fetch/decrypt Vicious Labyrinth Wayback/Facebook C2 commands")
    ap.add_argument("strings", nargs="*", help="manual base64 strings copied from Wayback/Facebook Intro")
    ap.add_argument("--file", help="text/html file containing candidate base64 strings")
    ap.add_argument("--no-fetch", action="store_true", help="do not query Wayback CDX when no strings/file are provided")
    args = ap.parse_args()

    candidates: list[Candidate] = []
    if args.file:
        text = open(args.file, "r", encoding="utf-8", errors="ignore").read()
        candidates.extend(extract_b64_candidates(text, args.file))
    if args.strings:
        candidates.extend(Candidate("manual", s) for s in args.strings)
    if not candidates and not args.no_fetch:
        candidates.extend(gather_online())

    candidates = unique_candidates(candidates)
    print(f"[+] total candidates: {len(candidates)}")

    keys = [("static", STATIC_KEY), ("dynamic", KNOWN_DYNAMIC_KEY)]
    hits: list[str] = []
    for c in candidates:
        for key_name, key in keys:
            hit = try_decrypt(c, key_name, key)
            if hit and hit not in hits:
                hits.append(hit)

    if not hits:
        print("[-] no decrypted C2 commands found")
        print("    If Wayback HTML is blocked, manually open each capture, copy the Intro base64, then run:")
        print("    python decode_wayback_c2.py '<base64_1>' '<base64_2>' ...")
        return

    print("\n[+] decrypted C2 commands:")
    for h in hits:
        print(h)


if __name__ == "__main__":
    main()
