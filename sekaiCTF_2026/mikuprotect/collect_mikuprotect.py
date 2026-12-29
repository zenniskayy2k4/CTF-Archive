#!/usr/bin/env python3
from pwn import *
import argparse
import ast
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path


context.log_level = "info"


POW_TOKEN_RE = re.compile(rb"sh\s+-s\s+([A-Za-z0-9_./+=:-]+)")

# Metadata nằm sau raw binary:
# round 01/10 target=b'Miku, Miku, you can call me Miku\n'
# hint: set rotors a=0x2377cc20 b=...
# send raw mikuprotect.vmp.exe (2552320 bytes):
META_RE = re.compile(
    rb"round\s+(\d+)/(\d+)\s+target=(b(?:'[^']*'|\"[^\"]*\"))\r?\n"
    rb"hint:\s*set\s+rotors\s+"
    rb"a=(0x[0-9a-fA-F]+)\s+"
    rb"b=(0x[0-9a-fA-F]+)\s+"
    rb"c=(0x[0-9a-fA-F]+)\s+"
    rb"d=(0x[0-9a-fA-F]+)\r?\n"
    rb"send\s+raw\s+([^\r\n]+?)\s+\((\d+)\s+bytes\):\r?\n?",
    re.S,
)


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def mkdirp(p: Path):
    p.mkdir(parents=True, exist_ok=True)


def run_pow_solver(token: str) -> str:
    cmd = f"curl -sSfL https://pwn.red/pow | sh -s {shlex.quote(token)}"
    log.info("solving PoW")
    p = subprocess.run(
        ["bash", "-lc", cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=180,
    )

    if p.returncode != 0:
        print("[!] PoW solver stderr:")
        print(p.stderr)
        raise RuntimeError("PoW solver failed")

    lines = [x.strip() for x in p.stdout.splitlines() if x.strip()]
    if not lines:
        raise RuntimeError("PoW solver returned empty output")

    sol = lines[-1]
    log.success(f"PoW solution: {sol}")
    return sol


def recv_until_pow_prompt(io, raw_log) -> bytes:
    buf = b""
    while b"solution:" not in buf.lower():
        d = io.recv(timeout=10)
        if not d:
            raise EOFError("EOF before PoW prompt")
        raw_log.write(d)
        raw_log.flush()
        buf += d

    return buf


def recv_round_blob_until_upload_prompt(io, raw_log, max_bytes=64 * 1024 * 1024) -> tuple[bytes, re.Match]:
    """
    Quan trọng:
    - Không dùng idle timeout để đoán hết binary.
    - Đọc tới khi thấy metadata + prompt upload ở CUỐI stream.
    - Metadata xuất hiện sau raw sample.
    """
    buf = bytearray()
    last_report = 0

    while True:
        d = io.recv(timeout=30)
        if not d:
            raise EOFError("EOF before upload prompt")

        raw_log.write(d)
        raw_log.flush()
        buf += d

        if len(buf) - last_report >= 512 * 1024:
            log.info(f"received {len(buf)} bytes after PoW")
            last_report = len(buf)

        if len(buf) > max_bytes:
            raise RuntimeError(f"received too much data without prompt: {len(buf)} bytes")

        # Chỉ scan phần cuối cho nhẹ, nhưng vẫn đủ chứa metadata.
        tail_start = max(0, len(buf) - 8192)
        tail = bytes(buf[tail_start:])
        m = META_RE.search(tail)
        if m:
            # convert match offset từ tail sang buf
            full_start = tail_start + m.start()
            full_end = tail_start + m.end()

            # Tạo một match-like bằng cách search lại trên suffix thật.
            # Search từ full_start để lấy offsets đúng trong full buffer.
            m2 = META_RE.search(bytes(buf), full_start)
            if not m2:
                raise RuntimeError("internal regex mismatch")

            return bytes(buf), m2


def parse_meta(m: re.Match) -> dict:
    round_idx = int(m.group(1))
    round_total = int(m.group(2))

    target_literal = m.group(3).decode()
    target = ast.literal_eval(target_literal)

    rotors = {
        "a": int(m.group(4), 16),
        "b": int(m.group(5), 16),
        "c": int(m.group(6), 16),
        "d": int(m.group(7), 16),
    }

    filename = m.group(8).decode(errors="replace")
    expected_size = int(m.group(9))

    return {
        "round_idx": round_idx,
        "round_total": round_total,
        "target_literal": target_literal,
        "target_hex": target.hex(),
        "target_text_repr": repr(target),
        "rotors": rotors,
        "upload_filename": filename,
        "expected_upload_size": expected_size,
    }


def split_sample_and_meta(blob: bytes, m: re.Match, meta: dict) -> tuple[bytes, bytes]:
    """
    Theo log của bạn: raw binary nằm trước dòng 'round xx/yy target=...'.
    """
    sample = blob[:m.start()]
    meta_tail = blob[m.start():m.end()]

    expected = meta["expected_upload_size"]

    if len(sample) == expected:
        return sample, meta_tail

    # Nếu trước marker có CRLF thừa hoặc terminal/log garbage nhỏ, thử trim.
    for suffix_trim in [b"\r\n", b"\n"]:
        if sample.endswith(suffix_trim) and len(sample) - len(suffix_trim) == expected:
            return sample[:-len(suffix_trim)], meta_tail

    # Nếu sample bị prefix text/banner trước đó, tìm MZ/ELF gần cuối sao cho đủ size.
    # Challenge tên file là .exe nên MZ khả năng cao.
    for magic in [b"MZ", b"\x7fELF"]:
        off = sample.rfind(magic)
        if off != -1 and len(sample) - off >= expected:
            cand = sample[off:off + expected]
            return cand, meta_tail

    # Fallback: nếu sample dài hơn expected, lấy expected bytes cuối trước metadata.
    if len(sample) > expected:
        cand = sample[-expected:]
        return cand, meta_tail

    # Nếu ngắn hơn thì dump nguyên để debug.
    return sample, meta_tail


def printable_meta(meta: dict) -> str:
    rs = meta["rotors"]
    return (
        f"round {meta['round_idx']:02d}/{meta['round_total']} "
        f"target={meta['target_text_repr']} "
        f"rotors a={rs['a']:#x} b={rs['b']:#x} c={rs['c']:#x} d={rs['d']:#x} "
        f"expected_upload_size={meta['expected_upload_size']}"
    )


def collect_one(args, idx: int) -> dict:
    outdir = Path(args.out) / f"session_{idx:03d}"
    mkdirp(outdir)

    rx_all_path = outdir / "rx_all.raw"
    sample_path = outdir / "mikuprotect.vmp.exe"
    meta_tail_path = outdir / "round_prompt.txt"
    meta_json_path = outdir / "metadata.json"

    result = {
        "session": idx,
        "host": args.host,
        "port": args.port,
        "ssl": args.ssl,
        "rx_all": str(rx_all_path),
        "sample": str(sample_path),
        "round_prompt": str(meta_tail_path),
        "metadata": str(meta_json_path),
        "error": None,
    }

    io = None
    try:
        with open(rx_all_path, "wb") as raw_log:
            io = remote(args.host, args.port, ssl=args.ssl)

            banner = recv_until_pow_prompt(io, raw_log)
            print("\n========== POW BANNER ==========")
            print(banner.decode(errors="replace"))
            print("================================\n")

            pm = POW_TOKEN_RE.search(banner)
            if not pm:
                raise RuntimeError("cannot parse PoW token")

            token = pm.group(1).decode()
            sol = run_pow_solver(token)
            io.sendline(sol.encode())

            log.info("PoW sent, now receiving raw sample until upload prompt")
            blob, mm = recv_round_blob_until_upload_prompt(
                io,
                raw_log,
                max_bytes=args.max_bytes,
            )

            meta = parse_meta(mm)
            sample, meta_tail = split_sample_and_meta(blob, mm, meta)

            sample_path.write_bytes(sample)
            meta_tail_path.write_bytes(meta_tail)

            meta.update({
                "pow_token": token,
                "pow_solution": sol,
                "round_blob_size": len(blob),
                "sample_size": len(sample),
                "sample_sha256": sha256(sample),
                "sample_magic": sample[:16].hex(),
                "meta_offset": mm.start(),
                "meta_end": mm.end(),
                "size_matches_prompt": len(sample) == meta["expected_upload_size"],
            })

            meta_json_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

            result.update({
                "round": meta["round_idx"],
                "target": meta["target_text_repr"],
                "sample_size": len(sample),
                "expected_upload_size": meta["expected_upload_size"],
                "sample_sha256": meta["sample_sha256"],
                "size_matches_prompt": meta["size_matches_prompt"],
            })

            log.success(printable_meta(meta))
            log.success(f"saved sample: {sample_path}")
            log.success(f"saved metadata: {meta_json_path}")

            if not meta["size_matches_prompt"]:
                log.warning(
                    f"sample size mismatch: got {len(sample)}, "
                    f"expected {meta['expected_upload_size']}. "
                    f"Check rx_all.raw for protocol noise."
                )

    except Exception as e:
        result["error"] = repr(e)
        log.error(f"session {idx} failed: {e}")

    finally:
        try:
            if io:
                io.close()
        except Exception:
            pass

    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="mikuprotect.chals.sekai.team")
    ap.add_argument("--port", type=int, default=1337)
    ap.add_argument("--ssl", action="store_true")
    ap.add_argument("--out", default="mikuprotect_dump")
    ap.add_argument("--trials", type=int, default=1)
    ap.add_argument("--max-bytes", type=int, default=64 * 1024 * 1024)
    args = ap.parse_args()

    mkdirp(Path(args.out))

    all_res = []
    for i in range(args.trials):
        log.info(f"========== collecting session {i} ==========")
        all_res.append(collect_one(args, i))

    summary_path = Path(args.out) / "summary.json"
    summary_path.write_text(json.dumps(all_res, indent=2), encoding="utf-8")

    print("\n========== SUMMARY ==========")
    for r in all_res:
        print(json.dumps(r, indent=2))
    print(f"\nsaved summary: {summary_path}")
    print("=============================\n")


if __name__ == "__main__":
    main()