#!/usr/bin/env python3
import struct
MASK = 0xffffffff

def rol32(x,r):
    r &= 31; x &= MASK
    return ((x << r) & MASK) | (x >> (32-r) if r else x)

def ror32(x,r):
    r &= 31; x &= MASK
    return (x >> r) | (((x << (32-r)) & MASK) if r else x)

def rol8(x,r):
    r &= 7; x &= 0xff
    return ((x << r) & 0xff) | (x >> (8-r) if r else x)

def ror8(x,r):
    r &= 7; x &= 0xff
    return (x >> r) | (((x << (8-r)) & 0xff) if r else x)

def pe_sections(data):
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    optsz = struct.unpack_from('<H', data, pe + 20)[0]
    base = struct.unpack_from('<Q', data, pe + 24 + 24)[0]
    sec_off = pe + 24 + optsz
    out = []
    for i in range(nsec):
        off = sec_off + 40*i
        name = data[off:off+8].split(b'\0')[0].decode(errors='ignore')
        vs, va, rawsz, rawptr = struct.unpack_from('<IIII', data, off+8)
        out.append((name, va, max(vs, rawsz), rawptr))
    return base, out

def va_to_off(data, va):
    base, secs = pe_sections(data)
    rva = va - base
    for _, sva, size, raw in secs:
        if sva <= rva < sva + size:
            return raw + (rva - sva)
    raise ValueError(hex(va))

def rb(data, va, n):
    return data[va_to_off(data, va):va_to_off(data, va)+n]

def u32(data, va):
    return struct.unpack('<I', rb(data, va, 4))[0]

def mix_round(s, k):
    a0,a1,a2,a3 = s
    v4 = (a0 + rol32(a1 ^ ((k - 1640531527) & MASK), (k + 15*(k//0x11) + 3) & 31)) & MASK
    v5 = rol32((v4 + a2 + 2135587861) & MASK, (k % 0xd + 5) & 31) ^ a1
    v6 = (a3 + rol32(v4 ^ 0xa5a5a5a5, (k % 0xb + 7) & 31) + a2) & MASK
    v7 = a3 ^ ror32((v6 + v5 - 2048144789) & MASK, (k % 7 + 11) & 31)
    return [v6 & MASK, v4 & MASK, v7 & MASK, v5 & MASK]

def absorb(state, data):
    seed = state[5] & 0xff
    seq = [len(data)&255, (len(data)>>8)&255, (len(data)>>16)&255, (len(data)>>24)&255] + list(data)
    for b in seq:
        cnt = state[4]
        idx = cnt & 3
        state[idx] ^= b << (8 * idx)
        state[(idx+1)&3] = (state[(idx+1)&3] + cnt + seed + b) & MASK
        cnt += 1
        state[4] = cnt
        if (cnt & 3) == 0:
            state[:4] = mix_round(state[:4], cnt + seed)
    return state

def H(seed, chunks):
    seed &= 0xff
    s = [seed ^ 0x243f6a88,
         ((-1640531527 * len(chunks)) & MASK) ^ 0x85a308d3,
         ((seed << 24) & MASK) ^ 0x13198a2e,
         ((73244475 * seed) & MASK) ^ 0x03707344,
         0, seed]
    for c in chunks:
        absorb(s, c)
    k = seed + s[4] + 1
    for i in range(12):
        s[:4] = mix_round(s[:4], (k + i) & MASK)
    return struct.pack('<IIII', *s[:4])

def decode_vm(exe):
    enc = rb(exe, 0x14001A51F, 0x4c8 + 900)
    out = bytearray(0x4c8)
    a,b,c = 428695667, 391915106, 2082220458
    t = 0
    for pos in range(0, 0x4c8, 3):
        t += 1; b = (pos + 1103515245*b + 12345) & MASK
        out[pos] = ((17*pos)&255) ^ enc[t] ^ ((b >> 17) & 255)
    t = 0
    for pos in range(1, 0x4c8, 3):
        c = (pos + 1103515245*c + 12345) & MASK
        out[pos] = enc[t+417] ^ ((c >> 17) & 255) ^ ((17*pos+29)&255)
        t += 1
    t = 0
    for pos in range(2, 0x4c8, 3):
        a = (pos + 1103515245*a + 12345) & MASK
        out[pos] = enc[t+833] ^ ((a >> 17) & 255) ^ ((17*pos+58)&255)
        t += 1
    return bytes(out)

def run_vm(code):
    r = [0]*8; pc = 0; out = bytearray(); steps = 0
    while pc < len(code) and steps < 0x4e20:
        steps += 1; op = code[pc]
        if op == 0x11: r[code[pc+1]&7] = code[pc+2]; pc += 3
        elif op == 0x22: r[code[pc+1]&7] ^= code[pc+2]; pc += 3
        elif op == 0x33: r[code[pc+1]&7] = (r[code[pc+1]&7] + code[pc+2]) & 255; pc += 3
        elif op == 0x44: r[code[pc+1]&7] = rol8(r[code[pc+1]&7], code[pc+2]); pc += 3
        elif op == 0x55: r[code[pc+1]&7] = ror8(r[code[pc+1]&7], code[pc+2]); pc += 3
        elif op == 0x66:
            a,b = code[pc+1]&7, code[pc+2]&7; r[a],r[b] = r[b],r[a]; pc += 3
        elif op == 0x77: r[code[pc+1]&7] = (123 - 59*r[code[pc+1]&7]) & 255; pc += 2
        elif op == 0x88:
            a,b = code[pc+1]&7, code[pc+2]&7; r[a] = ((r[a] + ror8(r[b],5)) ^ 0xa7) & 255; pc += 3
        elif op == 0x99: out.append(r[code[pc+1]&7]); pc += 2
        elif op == 0xc1: pc += 3
        elif op == 0xc2: pc += code[pc+1] + 2
        elif op == 0xaa: break
        else: raise RuntimeError(f'bad VM opcode {op:#x} at {pc:#x}')
    assert len(out) == 50
    return bytes(out)

def decode_stage_table(exe, secret, stage):
    bases = [0x14001A390,0x14001A3E0,0x14001A430,0x14001A480,0x14001A4D0]
    seed = u32(exe, 0x14001A370 + 4*stage)
    enc = rb(exe, bases[stage], 0x48)
    out = bytearray(0x48)
    adds = [93,-126,-89,-52,-15,22,59,96,-123,-86,-49,-12,25,62,99,-120,-83,-46]
    cur = seed
    for off in range(0, 0x48, 18):
        prev = cur
        for j in range(18):
            val = (off + 1664525*prev + 1013904223 + j) & MASK
            out[off+j] = enc[off+j] ^ ((37*off + adds[j]) & 255) ^ ((val >> 16) & 255)
            prev = val
        cur = prev       # important: no extra LCG step here
    out = bytearray(out[:64])
    if stage == 1:
        for i,b in enumerate(secret[:12] + secret[:4]): out[i] ^= b
    if stage == 3:
        for i,b in enumerate(secret[12:25] + secret[12:15]): out[i] ^= b
    return bytes(out)

def decode_v36(exe):
    enc = rb(exe, 0x14001A9F8, 0x33)
    out = bytearray(0x33)
    seed = 1699610411
    adds = [93,-126,-89,-52,-15,22,59,96,-123,-86,-49,-12,25,62,99,-120,-83]
    for off in range(0, 0x33, 17):
        prev = seed
        for j in range(min(17, 0x33-off)):
            val = (off + 1664525*prev + 1013904223 + j) & MASK
            out[off+j] = ((37*off + adds[j]) & 255) ^ enc[off+j] ^ ((val >> 16) & 255)
            prev = val
        seed = prev
    return bytes(out)

def stream_decrypt(key, data):
    w = lambda o: struct.unpack_from('<I', key, o)[0]
    a,b,c,d = w(0)^w(16), w(4)^w(20), w(8)^w(24), w(12)^w(28)
    prev = 0xa7
    out = bytearray()
    for i,ch in enumerate(data):
        for r in range(4):
            na = (rol32(b ^ ((i + 17 + r) & MASK), (r+5)&31) + a) & MASK
            nb = ror32((c + na + 1831565813) & MASK, (r+7)&31) ^ b
            nc = (i + rol32(nb ^ d, (r+9)&31) + c) & MASK
            nd = d ^ rol32((na + 461845907 + nc) & MASK, (r+11)&31)
            a,b,c,d = nc,na,nd,nb
        t = (i ^ ch ^ ((c>>16)&255) ^ ((b>>8)&255) ^ ((d>>24)&255)) & 255
        out.append((prev ^ (a&255) ^ t) & 255)
        prev = ch
    return bytes(out)

def main():
    exe = open('DucksPingPongV2.exe','rb').read()
    secret = run_vm(decode_vm(exe))
    tables = [decode_stage_table(exe, secret, i) for i in range(5)]
    stage_state = [t[32:48] for t in tables]
    v36 = decode_v36(exe)

    # The final IOCTL accepted branch contributes these 9 bytes at response+32.
    final_piece = struct.pack('<Q', 0x657f8b731456a911) + b'\xb3'

    blob = bytearray(37)
    blob[0:9] = v36[0:9]
    blob[9:18] = final_piece
    blob[18:27] = secret[25:34]
    blob[27:37] = bytes(v36[9+i] ^ stage_state[2][i] for i in range(10))

    left = [b'pond-left', stage_state[0], stage_state[1], stage_state[2], stage_state[3], stage_state[4], secret[34:50], v36[19:35]]
    right = [b'pond-right', v36[19:35], secret[34:50], stage_state[4], stage_state[3], stage_state[2], stage_state[1], stage_state[0]]
    key = H(0x91, left) + H(0x92, right)
    print(stream_decrypt(key, blob).decode())

if __name__ == '__main__':
    main()
