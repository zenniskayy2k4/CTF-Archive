#!/usr/bin/env python3
# solve.py

MASK32 = 0xffffffff

def rotl32(x, n):
    return ((x << n) & MASK32) | (x >> (32 - n))

def chacha20_block(key, counter, nonce):
    def le32(b):
        return int.from_bytes(b, "little")

    const = b"expand 32-byte k"
    st = [le32(const[i:i+4]) for i in range(0, 16, 4)]
    st += [le32(key[i:i+4]) for i in range(0, 32, 4)]
    st += [counter & MASK32]
    st += [le32(nonce[i:i+4]) for i in range(0, 12, 4)]

    w = st[:]

    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & MASK32
        w[d] ^= w[a]
        w[d] = rotl32(w[d], 16)

        w[c] = (w[c] + w[d]) & MASK32
        w[b] ^= w[c]
        w[b] = rotl32(w[b], 12)

        w[a] = (w[a] + w[b]) & MASK32
        w[d] ^= w[a]
        w[d] = rotl32(w[d], 8)

        w[c] = (w[c] + w[d]) & MASK32
        w[b] ^= w[c]
        w[b] = rotl32(w[b], 7)

    for _ in range(10):
        # column rounds
        qr(0, 4, 8, 12)
        qr(1, 5, 9, 13)
        qr(2, 6, 10, 14)
        qr(3, 7, 11, 15)

        # diagonal rounds
        qr(0, 5, 10, 15)
        qr(1, 6, 11, 12)
        qr(2, 7, 8, 13)
        qr(3, 4, 9, 14)

    return b"".join(
        ((x + y) & MASK32).to_bytes(4, "little")
        for x, y in zip(w, st)
    )

def chacha_xor(data, key, nonce, counter=0):
    out = bytearray()

    for off in range(0, len(data), 64):
        block = data[off:off+64]
        ks = chacha20_block(key, counter, nonce)
        counter = (counter + 1) & MASK32
        out.extend(a ^ b for a, b in zip(block, ks))

    return bytes(out)

def rc4(data, key):
    S = list(range(256))
    j = 0
    key = list(key)

    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]

    i = 0
    j = 0
    out = bytearray()

    for b in data:
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        k = S[(S[i] + S[j]) & 0xff]
        out.append(b ^ k)

    return bytes(out)

def lcg_xor(data, seed):
    s = seed & ((1 << 64) - 1)
    out = bytearray()

    for b in data:
        k = 0
        for sh in range(0, 64, 8):
            k ^= (s >> sh) & 0xff

        out.append(b ^ k)

        s = (
            s * 0x5851f42d4c957f2d
            + 0x14057b7ef767814f
        ) & ((1 << 64) - 1)

    return bytes(out)

def repeated_xor(data, key=b"skibidi"):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def decrypt(target_hex, rc4_key, nonce, seed):
    # Forward checker:
    # input -> xor skibidi -> RC4 -> LCG xor -> ChaCha xor -> compare target
    #
    # Reverse:
    # target -> ChaCha xor -> LCG xor -> RC4 -> xor skibidi
    x = bytes.fromhex(target_hex)
    x = chacha_xor(x, b"\xaa" * 32, nonce, 0)
    x = lcg_xor(x, seed)
    x = rc4(x, rc4_key)
    x = repeated_xor(x)
    return x

def main():
    part1 = decrypt(
        target_hex="fc76d409a3d8502fb9d7bae0b034b2",
        rc4_key=bytes(range(1, 17)),      # 01 02 ... 10
        nonce=b"E" * 12,
        seed=0xad66aa22,
    )

    part2 = decrypt(
        target_hex="4edd81cd848fdd2bc25aa6b7a91af7edf3",
        rc4_key=bytes(range(2, 18)),      # 02 03 ... 11
        nonce=b"E" * 12,
        seed=0xad66aa22,
    )

    part3 = decrypt(
        target_hex="3a8a52676447e6af6c10a9d56c25",
        rc4_key=bytes(range(2, 18)),      # 02 03 ... 11
        nonce=b"\x01" * 12,
        seed=0xe1155fef,
    )

    flag = part1 + part2 + part3

    print("[+] part1:", part1.decode())
    print("[+] part2:", part2.decode())
    print("[+] part3:", part3.decode())
    print("[+] flag :", flag.decode())

if __name__ == "__main__":
    main()