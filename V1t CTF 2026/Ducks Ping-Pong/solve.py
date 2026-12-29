import struct

EXE = "Ducks_Ping-Pong.exe"
SYS = "DucksKD.sys"

def load(path):
    with open(path, "rb") as f:
        return f.read()

def pe_sections(data):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    image_base = struct.unpack_from("<Q", data, pe + 24 + 24)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    sec_off = pe + 24 + opt_size

    sections = []
    for i in range(nsec):
        off = sec_off + 40 * i
        name = data[off:off+8].split(b"\x00")[0]
        virtual_size, virtual_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((name, virtual_addr, virtual_size, raw_ptr, raw_size))

    return image_base, sections

def va_to_off(data, va):
    image_base, sections = pe_sections(data)
    rva = va - image_base
    for name, vaddr, vsize, raw_ptr, raw_size in sections:
        size = max(vsize, raw_size)
        if vaddr <= rva < vaddr + size:
            return raw_ptr + (rva - vaddr)
    raise ValueError(f"VA not found: {va:#x}")

def read_bytes(data, va, n):
    off = va_to_off(data, va)
    return data[off:off+n]

def u64(b):
    return struct.unpack("<Q", b)[0]

exe = load(EXE)
sys = load(SYS)

# Driver constants
xmm_driver = read_bytes(sys, 0x1400032A0, 16)
k_blob = read_bytes(sys, 0x1400032B0, 24)

K0 = u64(k_blob[0:8])
K1 = u64(k_blob[8:16])
K2 = u64(k_blob[16:24])

# Expected FNV hashes from driver
H0 = 0x41F59F05E7B2AB5D
H1 = 0xF9AC95FED5FBF6A9
H2 = 0xA4C25EE6CD04DC19

q0 = K0 ^ H0
q1 = K1 ^ H1
q2 = K2 ^ H2

# lpMem is initialized as xmmword_1400034F0 ^ xmmword_1400034E0
x34e0 = read_bytes(exe, 0x1400034E0, 16)
x34f0 = read_bytes(exe, 0x1400034F0, 16)
lp = bytes(a ^ b for a, b in zip(x34e0, x34f0))

v15 = bytearray(32)
v15[0:16] = lp
v15[16:32] = xmm_driver

inbuf = bytearray(struct.pack("<Q", q2) * 4)
v11 = bytearray(struct.pack("<Q", q0) * 4)
v9 = bytearray(struct.pack("<Q", q1) * 2)
v10 = bytearray(struct.pack("<Q", q1) * 2)

v16 = bytearray(32)

# v16[0] = qword_140005700 ^ v15[0]
v16[0] = (q2 & 0xff) ^ v15[0]

# *(v16 + 1) = load(InBuffer + 1) ^ load(v15) ^ load(v15 + 1)
for i in range(16):
    v16[1+i] = inbuf[1+i] ^ v15[i] ^ v15[1+i]

# tail loop
for i in range(15):
    v16[17+i] = v15[16+i] ^ v15[17+i] ^ inbuf[17+i]

out = bytearray(32)
for i in range(16):
    out[i] = v9[i] ^ v16[i]
for i in range(16):
    out[16+i] = v16[16+i] ^ v10[i]

flag = bytes(v11[i] ^ out[i] for i in range(32))
print(flag.decode())