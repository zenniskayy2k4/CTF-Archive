import struct

def mix(v):
    v = v & 0xFFFFFFFFFFFFFFFF
    v = ((v >> 0x21) ^ v) & 0xFFFFFFFFFFFFFFFF
    v = (v * ((-0xae502812aa7333) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
    v = ((v >> 0x21) ^ v) & 0xFFFFFFFFFFFFFFFF
    v = (v * ((-0x3b314601e57a13ad) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
    v = ((v >> 0x21) ^ v) & 0xFFFFFFFFFFFFFFFF
    return v

ciphertext = bytes([
    0x9f, 0x12, 0xd9, 0x1b, 0xe2, 0x12, 0xbb, 0xba,
    0xfb, 0xf5, 0xfe, 0xe8, 0xa6, 0x32, 0xac, 0xc6,
    0x04, 0x36, 0x92, 0xd4, 0xc9, 0x3b, 0xbd, 0xbe,
    0x22, 0xa2, 0xb4, 0x83, 0x6b, 0x45, 0x03, 0xd3
])

# Try all 4 possible environment combinations
cases = {
    "Docker + overlay":  0xcd9aadd8d9c9a989 ^ 0xabcdef1234567890
}

for name, entropy_base in cases.items():
    entropy = mix(entropy_base)
    
    # gen_keystream
    keystream = bytearray(32)
    param2 = entropy
    for i in range(32):
        tmp = (param2 + i) & 0xFFFFFFFFFFFFFFFF
        tmp = ((tmp >> 0x21) ^ tmp) & 0xFFFFFFFFFFFFFFFF
        tmp = (tmp * ((-0xae502812aa7333) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
        tmp = ((tmp >> 0x21) ^ tmp) & 0xFFFFFFFFFFFFFFFF
        tmp = (tmp * ((-0x3b314601e57a13ad) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
        param2 = (tmp ^ (tmp >> 0x21)) & 0xFFFFFFFFFFFFFFFF
        keystream[i] = param2 & 0xFF

    flag = bytes(c ^ k for c, k in zip(ciphertext, keystream))
    
    printable = all(32 <= b < 127 for b in flag if b != 0)
    print(f"[{name}]: {flag}")
    if printable:
        print(f"  >>> FLAG: {flag.decode()}")
    print()