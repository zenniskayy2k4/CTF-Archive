from pathlib import Path
import collections
import struct
import sys

import repair_oas as base


def solve_bitplanes(eqs, nvars):
    vals = [0] * nvars
    ranks = []
    for bit in range(8):
        bit_eqs = []
        for mask, rhs_byte in eqs:
            bit_eqs.append((mask, (rhs_byte >> bit) & 1))
        sol, rank = base.gf2_solve(bit_eqs, nvars)
        ranks.append(rank)
        for i, bitval in enumerate(sol):
            vals[i] |= bitval << bit
    return vals, ranks


def load_holes(sys_len):
    p = Path("holes.txt")
    if not p.exists():
        return None
    holes = []
    for line in p.read_text().splitlines():
        if not line.strip():
            continue
        off_s, ln_s = line.split()[:2]
        off, ln = int(off_s), int(ln_s)
        if off < sys_len and off + ln > 64:
            holes.append((off, ln))
    return holes


def main(inp, outp):
    b = bytearray(Path(inp).read_bytes())
    L = len(b)
    N = (L - 5960) // 328
    R = 3 * N + 67
    sys_len = 64 * (N + 1)
    rec = b[sys_len:]

    header = bytes(x ^ y for x, y in zip(b[:64], base.HEADER_KS))
    hq = list(struct.unpack("<8Q", header))
    qcc0 = hq[3] ^ base.sm(0x47D3E2A91CB8056F ^ hq[2])
    qcc8 = hq[4] ^ base.sm(0xD819AB344CE60771 ^ hq[1] ^ hq[3])
    seed0 = struct.unpack_from("<Q", rec, 0)[0]
    master = base.invsm(seed0) ^ 0x63617073756C6533
    print(f"N={N} R={R} qcc0={qcc0:016x} qcc8={qcc8:016x} master={master:016x}")

    spec = base.specials(N, master)
    A, B = base.make_ab(N, R, master, spec)
    chunks = [bytearray(b[64 + i * 64 : 64 + (i + 1) * 64]) for i in range(N)]

    unknown = [set() for _ in range(64)]
    holes = load_holes(sys_len)
    if holes is None:
        holes = []
        i = 0
        while i < sys_len:
            if b[i] == 0:
                j = i
                while j < sys_len and b[j] == 0:
                    j += 1
                if j - i >= 16:
                    holes.append((i, j - i))
                i = j
            else:
                i += 1
    for i, ln in holes:
        for off in range(max(i, 64), min(i + ln, sys_len)):
            ci = (off - 64) // 64
            bi = (off - 64) % 64
            unknown[bi].add(ci)
    print("holes", len(holes), "unknown bytes", sum(len(x) for x in unknown))

    records = []
    typecnt = collections.Counter()
    for ri in range(R):
        seed, q2, q3 = struct.unpack_from("<QQQ", rec, ri * 88)
        terms, typ = base.terms_for(ri, N, spec, A, B, seed)
        deg = q2 ^ base.sm(seed)
        if deg != len(terms):
            raise SystemExit(f"degree mismatch at {ri}: {deg} != {len(terms)}")
        ks = base.rec_ks(qcc8 ^ seed ^ q3)
        payload = bytes(rec[ri * 88 + 24 + j] ^ ks[j] for j in range(64))
        records.append((terms, payload, typ, deg))
        typecnt[(typ, deg)] += 1
    print("using records", len(records), typecnt)

    solved_total = 0
    low_rank = []
    for bi in range(64):
        vars_sorted = sorted(unknown[bi])
        if not vars_sorted:
            continue
        vid = {c: k for k, c in enumerate(vars_sorted)}
        eqs = []
        for terms, payload, _typ, _deg in records:
            rhs = payload[bi]
            mask = 0
            for t in terms:
                if t in vid:
                    mask ^= 1 << vid[t]
                else:
                    rhs ^= chunks[t][bi]
            eqs.append((mask, rhs))
        vals, ranks = solve_bitplanes(eqs, len(vars_sorted))
        if min(ranks) < len(vars_sorted):
            low_rank.append((bi, len(vars_sorted), ranks))
        for c, k in vid.items():
            chunks[c][bi] = vals[k]
            solved_total += 1
    print("solved bytes", solved_total)
    if low_rank:
        print("low rank", low_rank[:10])

    for i, c in enumerate(chunks):
        b[64 + i * 64 : 64 + (i + 1) * 64] = c
    Path(outp).write_bytes(b)

    mismatches = []
    for ri, (terms, payload, typ, deg) in enumerate(records):
        x = bytearray(64)
        for t in terms:
            for j, v in enumerate(chunks[t]):
                x[j] ^= v
        if payload != bytes(x):
            mismatches.append((ri, typ, deg))
    print("parity mismatches", len(mismatches), collections.Counter((t, d) for _, t, d in mismatches))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
