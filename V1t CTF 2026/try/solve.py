D = open("chall.exe", "rb").read()

def off(va):
    return 0x2c00 + (va - 0x404000)

bytecode = D[off(0x4043A8):off(0x4043A8)+0x16d]

def rol8(x, s):
    s &= 7
    return x if s == 0 else ((x << s) & 0xff) | (x >> (8 - s))

def ror8(x, s):
    s &= 7
    return x if s == 0 else (x >> s) | ((x << (8 - s)) & 0xff)

def h(a1, a2):
    v = ((-1640531527 * a1) & 0xffffffff) ^ ((73244475 * a2) & 0xffffffff) ^ 0x6D2B79F5
    v3 = (2146121005 * (((v >> 16) ^ v) & 0xffffffff)) & 0xffffffff
    t = ((v3 >> 15) ^ v3) & 0xffffffff
    m = (-2073254261 * t) & 0xffffffff
    v4 = ((m >> 16) ^ m) & 0xffffffff
    return ((v4 >> 24) ^ ((v4 >> 16) & 255) ^ ((v4 >> 8) & 255) ^ (v4 & 255)) & 255

seed = 167
code = [ror8(bytecode[i] ^ h(i, seed), (seed ^ i) & 7) for i in range(len(bytecode))]

flag = [None] * 22
pc = 0
curidx = None
ops = []

while True:
    op = code[pc]
    pc += 1

    if op == 0x5d:      # noise
        pc += 1

    elif op == 0x4b:    # load input[index]
        curidx = code[pc]
        pc += 1
        ops = []

    elif op == 0x71:    # xor imm
        ops.append(("xor", code[pc]))
        pc += 1

    elif op == 0x32:    # add imm
        ops.append(("add", code[pc]))
        pc += 1

    elif op == 0x18:    # rol imm
        ops.append(("rol", code[pc]))
        pc += 1

    elif op == 0xd4:    # compare imm
        want = code[pc]
        pc += 1

        for b in range(256):
            x = b
            for typ, val in ops:
                if typ == "xor":
                    x ^= val
                elif typ == "add":
                    x = (x + val) & 0xff
                elif typ == "rol":
                    x = rol8(x, val)

            if x == want:
                flag[curidx] = b
                break

    elif op == 0xa9:    # pair constraint, skip; used as extra verification
        pc += 4

    elif op == 0xee:
        pc += 1
        break

    else:
        raise Exception(f"bad opcode {op:02x} at {pc-1}")

print(bytes(flag).decode())