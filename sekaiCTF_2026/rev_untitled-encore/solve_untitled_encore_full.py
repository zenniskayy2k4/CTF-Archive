#!/usr/bin/env python3
from pathlib import Path
from struct import pack

BIN = Path(__file__).with_name('untitled-encore.exe')
if not BIN.exists():
    BIN = Path('/mnt/data/untitled-encore.exe')

BASE = 0x140000000
RDATA_VA = 0x14000E000
RDATA_OFF = 0xC800

def va_off(va: int) -> int:
    return RDATA_OFF + (va - RDATA_VA)

def rol32(x, r):
    r &= 31; x &= 0xffffffff
    return ((x << r) | (x >> (32-r))) & 0xffffffff

def rol8(x, r):
    r &= 7; x &= 0xff
    return ((x << r) | (x >> (8-r))) & 0xff

def ror8(x, r):
    r &= 7; x &= 0xff
    return ((x >> r) | (x << (8-r))) & 0xff

def extract_chunks():
    pe = BIN.read_bytes()
    # Embedded eBPF ELF is copied from unk_14000E700, size 0xBB8.
    elf = pe[va_off(0x14000E700):va_off(0x14000E700)+0xBB8]
    text = elf[0x40:0x40+0x8b0]
    ro = elf[0x8f0:0x8f0+0x1ac]

    # .rodata starts with marker; the obfuscated 4-byte challenge bytecode follows it.
    marker = bytes.fromhex('d62791a84c03f57eb9106ac23588')
    assert ro.startswith(marker)
    p = 0
    v14 = p + 15
    n = int.from_bytes(ro[v14+1:v14+3], 'little')
    start = v14 + ro[v14] + 3
    bytecode = ro[start:start+n]
    return pe, text, bytecode

def decode_bytecode(bytecode):
    out = []
    for off in range(0, len(bytecode), 4):
        raw = bytecode[off:off+4]
        if len(raw) < 4: break
        dec = bytes([
            raw[0] ^ ((17*off - 93) & 0xff),
            raw[1] ^ ((29*off + 17) & 0xff),
            raw[2] ^ ((31*off + 123) & 0xff),
            raw[3] ^ ((37*off - 59) & 0xff),
        ])
        out.append((dec[0], dec[1], dec[2], dec[3], off))
        if dec[0] == 0xf0:
            break
    return out

def valid_notes(i):
    for b0 in range(256):
        lane = b0 & 7
        kind = (b0 >> 3) & 3
        flick = (b0 >> 5) & 1
        bit6 = (b0 >> 6) & 1
        if lane > 4 or kind > 2:
            continue
        if bit6 != ((lane - i) & 1):
            continue
        for delta in range(3, 17):
            yield b0, delta

def obf_step(state, idx, b0, d):
    s = 73*idx + state + 17*b0 + 31*d
    v6 = s & 0xffff
    v7 = (s ^ (v6 >> 8)) & 0xff
    new_state = rol32((v7 + (d | (b0 << 8)) + (v6 ^ state)) & 0xffffffff, (idx & 7) + 1)
    return v7, new_state

def solve_chart(decoded):
    # 0x21 checks the fixed header [magic || uint32(chart_length)].
    fixed = (0x7FE56A1D04390025).to_bytes(8, 'little') + pack('<I', 40)
    state = 834924557
    dops = []
    for op, a, b, c, off in decoded:
        if op == 0x21:
            assert a < len(fixed) and fixed[a] == b
            state = (a + 33*((c ^ ((state + b) & 0xffffffff)) & 0xffffffff)) & 0xffffffff
        elif op == 0x44:
            dops.append((a, b, c))
        elif op in (0x62, 0x8b, 0xf0):
            break
        else:
            raise RuntimeError(f'unknown pre-solve opcode {op:#x} at {off:#x}')

    assign = {}
    def dfs(k, st):
        if k == len(dops):
            return True
        idx, want_v7, want_low = dops[k]
        for b0, d in valid_notes(idx):
            got_v7, new = obf_step(st, idx, b0, d)
            if got_v7 == want_v7 and (new & 0xff) == want_low:
                assign[idx] = (b0, d)
                if dfs(k+1, new):
                    return True
                assign.pop(idx, None)
        return False
    assert dfs(0, state)

    chart = bytearray(40)
    for i in range(20):
        chart[2*i], chart[2*i+1] = assign[i]
    return bytes(chart)

def stage1(chart):
    a0 = 0x6d697275
    a1 = 0x6e656e65
    a2 = 0x6b616e61
    mask = 0
    lanes = [0]*5
    kinds = [0]*3
    prev = 0
    for i in range(20):
        b0 = chart[2*i]
        d = chart[2*i+1]
        lane = b0 & 7
        kind = (b0 >> 3) & 3
        flick = (b0 >> 5) & 1
        bit6 = (b0 >> 6) & 1
        assert lane <= 4 and kind <= 2 and 3 <= d <= 16 and bit6 == ((lane - i) & 1)
        idx = ((lane ^ i) & 3) + prev + 120*d
        a0 = rol32((a0 + 73244475*(lane+1) + i + 295559667*d) & 0xffffffff,
                   flick + 3*(kind+1))
        term = (idx & 0xffff) | ((b0 | (d << 8)) << 16)
        a1 ^= rol32(term & 0xffffffff, i + lane)
        a1 &= 0xffffffff
        a2 = (a2 + (a0 ^ a1) + (flick + 3)*(kind + 17)) & 0xffffffff
        lanes[lane] = (lanes[lane] + d + bit6 + 3*kind + 5*flick) & 0xffff
        kinds[kind] = (kinds[kind] + d + lane + (i & 3)) & 0xffff
        mask |= 1 << ((lane + kind + 4*lane + idx//120) % 25)
        prev = idx
    return a0, a1, a2, mask, tuple(lanes), tuple(kinds)

def sub_005ab0(decoded, chart):
    fixed = (0x7FE56A1D04390025).to_bytes(8, 'little') + pack('<I', 40)
    state = 834924557
    out1 = bytearray(32)
    out2 = bytearray(32)
    for op, a, b, c, off in decoded:
        if op == 0x21:
            assert a < len(fixed) and fixed[a] == b
            state = (a + 33*((c ^ ((state + b) & 0xffffffff)) & 0xffffffff)) & 0xffffffff
        elif op == 0x44:
            idx = a
            b0, d = chart[2*idx], chart[2*idx+1]
            got, state2 = obf_step(state, idx, b0, d)
            assert got == b and (state2 & 0xff) == c
            state = state2
        elif op == 0x62:
            idx = a
            val = (b + idx + c*chart[(7*idx+3) & 0x1f] + ((state >> (8*(idx&3))) & 0xffffffff)) & 0xff
            out1[idx] = val
            state = rol32((b + val*(c|1) + state) & 0xffffffff, (idx&7)+1)
        elif op == 0x8b:
            idx = a
            j = (11*idx + 7) & 0x1f
            val = (c + idx + out1[(5*idx+1) & 0x1f] + ((state >> (8*(idx&3))) & 0xffffffff) + (b|1)*chart[j]) & 0xff
            out2[idx] = val
            state = rol32((c + b + (val ^ state)) & 0xffffffff, (c&7)+1)
        elif op == 0xf0:
            return bytes(out1), bytes(out2)
        else:
            raise RuntimeError(f'bad opcode {op:#x}')
    raise RuntimeError('missing stop')

def parse_bpf(text):
    ins = []
    for i in range(0, len(text), 8):
        code = text[i]
        regs = text[i+1]
        dst = regs & 0xf
        src = regs >> 4
        off = int.from_bytes(text[i+2:i+4], 'little', signed=True)
        imm = int.from_bytes(text[i+4:i+8], 'little', signed=True)
        ins.append((code, dst, src, off, imm))
    return ins

def run_bpf(text, input_data, rodata):
    ins = parse_bpf(text)
    regs = [0]*11
    regs[1] = 0x10000000   # input base
    regs[2] = 0x20000000   # scratch/output stack base
    regs[3] = 0x30000000   # obfuscated bytecode base
    regs[4] = len(rodata)
    regs[5] = len(input_data)
    stack = bytearray(64)

    def load(addr, size):
        for base, buf in ((0x10000000, input_data), (0x20000000, stack), (0x30000000, rodata)):
            off = addr - base
            if 0 <= off and off + size <= len(buf):
                return int.from_bytes(buf[off:off+size], 'little')
        raise RuntimeError(f'bad BPF read addr={addr:#x}, size={size}')

    pc = 0
    for _ in range(200000):
        code, dst, src, off, imm = ins[pc]
        pc += 1
        cls = code & 7
        op = code & 0xf0
        srcmode = code & 8

        if code == 0x05:  # ja
            pc += off
            continue
        if code in (0x15,0x1d,0x25,0x35,0x3d,0x55,0x5d,0xb5,0xbd,0xa5,0xad,0x2d):
            a = regs[dst]
            b = regs[src] if srcmode else (imm & 0xffffffff)
            if op == 0x10: cond = a == b
            elif op == 0x20: cond = a > b
            elif op == 0x30: cond = a >= b
            elif op == 0x50: cond = a != b
            elif op == 0xb0: cond = a <= b
            elif op == 0xa0: cond = a < b
            else: raise RuntimeError(f'jump opcode {code:#x}')
            if cond: pc += off
            continue
        if code in (0x61,0x69,0x71,0x79):
            size = {0x61:4, 0x69:2, 0x71:1, 0x79:8}[code]
            regs[dst] = load((regs[src] + off) & 0xffffffffffffffff, size)
            continue
        if code == 0x73:  # stx b [dst+off], src
            pos = regs[dst] + off - 0x20000000
            assert 0 <= pos < len(stack)
            stack[pos] = regs[src] & 0xff
            continue
        if code == 0x95:
            assert regs[0] == 0
            return bytes(stack[:32])

        if cls not in (4, 7):
            raise RuntimeError(f'unsupported BPF opcode {code:#x}')
        v = regs[src] if srcmode else (imm & 0xffffffff)
        cur = regs[dst] & (0xffffffff if cls == 4 else 0xffffffffffffffff)
        if op == 0x00: res = cur + v
        elif op == 0x10: res = cur - v
        elif op == 0x20: res = cur * v
        elif op == 0x40: res = cur | v
        elif op == 0x50: res = cur & v
        elif op == 0x60: res = cur << (v & 63)
        elif op == 0x70: res = cur >> (v & 63)
        elif op == 0xa0: res = cur ^ v
        elif op == 0xb0: res = v
        else: raise RuntimeError(f'unsupported ALU opcode {code:#x}')
        regs[dst] = res & (0xffffffff if cls == 4 else 0xffffffffffffffff)
    raise RuntimeError('BPF did not terminate')

def custom_hash(parts):
    st = bytearray()
    for x in (1095451987,1651728201,1769365350,1635087474,1768709996,845112694,557199920,1780286521):
        st += pack('<I', x)
    ctr = 0
    for part in parts:
        for byte in part:
            i = ctr & 0x1f
            j = (7*i + 13) & 0x1f
            t = st[j] ^ byte
            v = (st[i] + 61*ctr + rol8(t, ctr & 7)) & 0xff
            z = rol8(v, t & 7)
            st[i] = z
            st[j] ^= ror8((i + byte + z) & 0xff, (i + ctr) & 7)
            st[j] &= 0xff
            ctr += 1
    v15, v16, v17 = 2, -16, -36
    while v15 - 2 < 0x60:
        for n, add in enumerate([0,1,2,3,4,5,6,7]):
            # mechanically equivalent to the unrolled mixer in sub_140009070
            pass
        # keep the unrolled form to avoid cleverness bugs
        v18=(v17+13)&31; v19=(v15-2)&31; v20=(v16-11)&31; v21=v16&31
        v22=rol8((v15-2+st[v20]+st[v19])&255, st[v18]&7); st[v19]=v22
        v23=(v17-2)&31; st[v20]^=ror8((st[v18]+v22-91)&255, (v15-2)&7); st[v20]&=255
        v24=(v15-1)&31; v25=rol8((v15-1+st[v21]+st[v24])&255, st[v23]&7); st[v24]=v25
        v26=v15&31; v27=(v17+15)&31; v28=(v16+11)&31; st[v21]^=ror8((st[v23]+v25-91)&255, (v15-1)&7); st[v21]&=255
        v29=(v16-10)&31; v30=rol8((v15+st[v28]+st[v26])&255, st[v27]&7); st[v26]=v30
        v31=v17&31; st[v28]^=ror8((st[v27]+v30-91)&255, v15&7); st[v28]&=255
        v32=(v15+1)&31; v33=rol8((v15+1+st[v29]+st[v32])&255, st[v31]&7); st[v32]=v33
        v34=(v15+2)&31; v35=(v17-15)&31; v36=(v16+1)&31; st[v29]^=ror8((st[v31]+v33-91)&255, (v15+1)&7); st[v29]&=255
        v37=rol8((v15+2+st[v36]+st[v34])&255, st[v35]&7); st[v34]=v37
        v39=(v15+3)&31; v40=(v17+2)&31; st[v36]^=ror8((st[v35]+v37-91)&255, (v15+2)&7); st[v36]&=255
        v41=(v16+12)&31; v42=rol8((v15+3+st[v41]+st[v39])&255, st[v40]&7); st[v39]=v42
        v44=(v15+4)&31; v45=(v17-13)&31; st[v41]^=ror8((st[v40]+v42-91)&255, (v15+3)&7); st[v41]&=255
        v46=(v16-9)&31; v47=rol8((v15+4+st[v46]+st[v44])&255, st[v45]&7); st[v44]=v47
        v48=(v16+2)&31; v49=(v15+5)&31; v50=(v17+4)&31; st[v46]^=ror8((st[v45]+v47-91)&255, (v15-4)&7); st[v46]&=255
        v51=rol8((v15+5+st[v48]+st[v49])&255, st[v50]&7); st[v49]=v51
        v17 -= 120; v16 += 88; v15 += 8
        st[v48] ^= ror8((st[v50]+v51-91)&255, (v15-11)&7); st[v48] &= 255
    return bytes(st)

def kdf(seed, n):
    out = b''
    ctr = 0
    while len(out) < n:
        out += custom_hash([b'stream:', seed, pack('<I', ctr)])
        ctr += 1
    return out[:n]

def event_trace(chart):
    ev = bytearray(b'MMW4CC-SEKAI-CANON\x00')
    prev = 0
    for i in range(20):
        b0, d = chart[2*i], chart[2*i+1]
        lane = b0 & 7
        kind = (b0 >> 3) & 3
        flick = (b0 >> 5) & 1
        idx = ((lane ^ i) & 3) + prev + 120*d
        ev += bytes([idx & 0xff, (idx >> 8) & 0xff, lane, d, kind, flick])
        import struct
        ev += struct.pack('<f', (d & 3)*0.125 + lane)
        ev += struct.pack('<f', ((kind + flick) % 3) + 1.0)
        prev = idx
    return bytes(ev)

def chart_key(chart):
    s = stage1(chart)
    summary = bytearray()
    for x in s[:4]:
        summary += pack('<I', x)
    for x in s[4]:
        summary.append(x & 0xff)
    for x in s[5]:
        summary.append(x & 0xff)
    assert len(summary) == 24
    return custom_hash([b'cpp-chart-key:', event_trace(chart), bytes(summary)])

def decrypt_flag(pe, chart, bpf_out, ckey):
    blob = pe[va_off(0x14000F2B8):va_off(0x14000F2B8)+42]
    assert blob[:16] == pe[va_off(0x14000E6E8):va_off(0x14000E6E8)+16]
    n = int.from_bytes(blob[16:20], 'little')
    enc = blob[20:20+n]
    # Important order from Windows x64 args in sub_140003A10:
    # ["cpp-final:", chart_key, bpf_output, chart]
    seed = custom_hash([b'cpp-final:', ckey, bpf_out, chart])
    return bytes(x ^ y for x, y in zip(enc, kdf(seed, n)))

def main():
    pe, bpf_text, bytecode = extract_chunks()
    decoded = decode_bytecode(bytecode)
    chart = solve_chart(decoded)
    st = stage1(chart)
    assert st == (0xd75245e2, 0x3bbe10e9, 0x3c500f48, 0x01ebd885, (56,34,54,33,65), (97,73,60))
    buf1, buf2 = sub_005ab0(decoded, chart)
    input_data = (0x7FE56A1D04390025).to_bytes(8, 'little') + pack('<I', len(chart)) + chart + buf1
    bpf_out = run_bpf(bpf_text, input_data, bytecode)
    assert bpf_out == buf2
    ckey = chart_key(chart)
    flag = decrypt_flag(pe, chart, bpf_out, ckey)
    print('chart =', chart.hex())
    print('stage1 =', ' '.join(hex(x) if isinstance(x,int) else str(x) for x in st))
    print('buf1 =', buf1.hex())
    print('bpf_out/buf2 =', bpf_out.hex())
    print('chart_key =', ckey.hex())
    print('flag =', flag.decode())

if __name__ == '__main__':
    main()
