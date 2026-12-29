#!/usr/bin/env python3
import argparse
import ctypes
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_BIN = Path('rayray')
DEFAULT_LIBC = Path('libc.so.6')
DEFAULT_LD = Path('ld-linux-x86-64.so.2')
DEFAULT_FLAG = Path('flag.txt')


def load_libc(path: str | None):
    if path and Path(path).exists():
        libc = ctypes.CDLL(str(Path(path).resolve()))
    else:
        # glibc rand() has been stable for this challenge; this is only fallback.
        libc = ctypes.CDLL('libc.so.6')
    libc.srand.argtypes = [ctypes.c_uint]
    libc.srand.restype = None
    libc.rand.argtypes = []
    libc.rand.restype = ctypes.c_int
    return libc


def idx_for_seed(libc, seed: int) -> int:
    libc.srand(ctypes.c_uint(seed))
    return int(libc.rand()) % 100


def ordered_seed_candidates(window: int):
    now = int(time.time())
    # Try closest seconds first: now, now-1, now+1, now-2, now+2, ...
    yield now
    for d in range(1, window + 1):
        yield now - d
        yield now + d


def unique_index_candidates(libc, window: int):
    seen = set()
    out = []
    for seed in ordered_seed_candidates(window):
        idx = idx_for_seed(libc, seed)
        if idx in seen:
            continue
        seen.add(idx)
        out.append((seed, idx))
    return out


def looks_like_flag(data: bytes) -> bool:
    low = data.lower()
    return (b'flag{' in low or b'kaliteam{' in low or
            (b'DATA:' in data and b'No flag here' not in data and b'not found' not in low))


def recv_some(sock: socket.socket, total_timeout: float = 2.0) -> bytes:
    sock.setblocking(False)
    end = time.time() + total_timeout
    chunks = []
    while time.time() < end:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            # keep collecting briefly after receiving data
            end = max(end, time.time() + 0.15)
        except BlockingIOError:
            time.sleep(0.03)
    return b''.join(chunks)


def try_remote(host: str, port: int, idx: int, timeout: float) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        # The program prints the prompt before waiting for input.
        try:
            _ = s.recv(4096)
        except socket.timeout:
            pass
        s.sendall(str(idx).encode() + b'\n')
        return recv_some(s, total_timeout=timeout)


def make_local_dir(binary: Path, libc_path: Path, ld_path: Path, flag_path: Path | None) -> tempfile.TemporaryDirectory:
    td = tempfile.TemporaryDirectory(prefix='rayray_')
    root = Path(td.name)
    shutil.copy2(binary, root / 'rayray')
    shutil.copy2(libc_path, root / 'libc.so.6')
    shutil.copy2(ld_path, root / 'ld-linux-x86-64.so.2')
    if flag_path and flag_path.exists():
        shutil.copy2(flag_path, root / 'flag.txt')
    os.chmod(root / 'rayray', 0o755)
    os.chmod(root / 'ld-linux-x86-64.so.2', 0o755)
    return td


def try_local(workdir: Path, idx: int, timeout: float) -> bytes:
    p = subprocess.Popen([str(workdir / 'rayray')], cwd=str(workdir),
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        out, _ = p.communicate(str(idx).encode() + b'\n', timeout=timeout)
        return out
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        return out


def main():
    ap = argparse.ArgumentParser(description='Solve rayray: predict srand(time(NULL)); rand() % 100 flag block')
    ap.add_argument('host', nargs='?', help='remote host')
    ap.add_argument('port', nargs='?', type=int, help='remote port')
    ap.add_argument('-w', '--window', type=int, default=8, help='seconds around current time to try, default: 8')
    ap.add_argument('--libc', default=str(DEFAULT_LIBC), help='challenge libc path')
    ap.add_argument('--bin', default=str(DEFAULT_BIN), help='local binary path')
    ap.add_argument('--ld', default=str(DEFAULT_LD), help='local loader path')
    ap.add_argument('--flag', default=str(DEFAULT_FLAG), help='local flag path to copy as ./flag.txt')
    ap.add_argument('--timeout', type=float, default=2.0)
    args = ap.parse_args()

    libc = load_libc(args.libc)
    candidates = unique_index_candidates(libc, args.window)
    print('[*] candidate indexes:', ', '.join(f'{idx}(seed={seed})' for seed, idx in candidates))

    if args.host and args.port:
        for seed, idx in candidates:
            print(f'[*] remote try seed={seed} idx={idx}')
            try:
                data = try_remote(args.host, args.port, idx, args.timeout)
            except Exception as e:
                print(f'[!] connection failed for idx={idx}: {e}')
                continue
            text = data.decode(errors='replace')
            print(text)
            if looks_like_flag(data):
                print(f'[+] success with idx={idx} seed={seed}')
                return
        print('[!] no flag found. Increase --window or check host/port.')
        sys.exit(1)

    # Local mode: launch a fresh process per candidate. This is deliberate, because each
    # run calls time(NULL) once, so a short candidate window reliably covers the run time.
    binary = Path(args.bin)
    libc_path = Path(args.libc)
    ld_path = Path(args.ld)
    flag_path = Path(args.flag) if args.flag else None
    if not binary.exists() or not libc_path.exists() or not ld_path.exists():
        print('[!] local files missing; pass host/port for remote or set --bin/--libc/--ld')
        sys.exit(1)

    with make_local_dir(binary, libc_path, ld_path, flag_path) as td:
        workdir = Path(td)
        for seed, idx in candidates:
            print(f'[*] local try seed={seed} idx={idx}')
            data = try_local(workdir, idx, args.timeout)
            text = data.decode(errors='replace')
            print(text)
            if looks_like_flag(data):
                print(f'[+] success with idx={idx} seed={seed}')
                return
    print('[!] no flag found. Increase --window.')
    sys.exit(1)


if __name__ == '__main__':
    main()
