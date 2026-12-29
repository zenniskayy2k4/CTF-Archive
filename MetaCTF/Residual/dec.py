#!/usr/bin/env python3
import hashlib
import os
import sys

BLOCK_SIZE = 0x400000
LABEL = b"Fusion Software Group"


def plain_name_from_enc(path):
    return os.path.basename(path).replace(".enc.", ".")


def select_window(machine_name, file_name, length, nonce):
    if length >= BLOCK_SIZE:
        return 0

    material = (
        machine_name.encode("utf-8")
        + file_name.encode("utf-8")
        + length.to_bytes(4, "little")
        + nonce
        + LABEL
    )
    value = int.from_bytes(hashlib.sha256(material).digest()[:4], "little")
    return value % (BLOCK_SIZE - length + 1)


def recover_keystream(known_enc_path, known_plain_path, machine_name):
    plain_name = os.path.basename(known_plain_path)

    with open(known_plain_path, "rb") as f:
        known = f.read(BLOCK_SIZE)

    with open(known_enc_path, "rb") as f:
        nonce = f.read(12)
        first_ct = f.read(len(known))

    offset = select_window(machine_name, plain_name, len(known), nonce)
    keystream = bytearray(BLOCK_SIZE)
    known_mask = bytearray(BLOCK_SIZE)

    recovered = bytes(a ^ b for a, b in zip(first_ct, known))
    keystream[offset : offset + len(recovered)] = recovered
    known_mask[offset : offset + len(recovered)] = b"\x01" * len(recovered)

    print(f"[*] MachineName : {machine_name}")
    print(f"[*] Nonce       : {nonce.hex()}")
    print(f"[*] Plain file  : {plain_name}")
    print(f"[*] Offset      : {offset}")
    print(f"[*] Keystream   : {len(recovered)} bytes recovered")
    return bytes(keystream), bytes(known_mask)


def decrypt_file(enc_path, keystream, known_mask, machine_name):
    dst_path = enc_path.replace(".enc.", ".")
    plain_name = plain_name_from_enc(enc_path)
    chunks = []

    with open(enc_path, "rb") as f:
        nonce = f.read(12)
        while True:
            ct_with_tag = f.read(BLOCK_SIZE + 16)
            if not ct_with_tag:
                break
            if len(ct_with_tag) < 16:
                raise ValueError("truncated block: missing 16-byte tag")

            ct = ct_with_tag[:-16]
            offset = select_window(machine_name, plain_name, len(ct), nonce)
            if 0 in known_mask[offset : offset + len(ct)]:
                raise ValueError(
                    f"missing keystream coverage for {plain_name}: "
                    f"need offset={offset} len={len(ct)}"
                )

            chunks.append(bytes(a ^ b for a, b in zip(ct, keystream[offset : offset + len(ct)])))

    with open(dst_path, "wb") as f:
        for chunk in chunks:
            f.write(chunk)

    print(f"[+] Decrypted: {os.path.basename(enc_path)} -> {os.path.basename(dst_path)}")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print("Usage: python dec.py <known.enc> <known.plain> <target.enc> <machine_name>")
        sys.exit(1)

    print(f"[*] Recovering keystream from: {os.path.basename(sys.argv[1])}")
    keystream, known_mask = recover_keystream(sys.argv[1], sys.argv[2], sys.argv[4])
    decrypt_file(sys.argv[3], keystream, known_mask, sys.argv[4])
    print("[*] Done.")