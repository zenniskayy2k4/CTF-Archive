from pathlib import Path
import struct

data = Path("corrupt2.png").read_bytes()
pos = 8

xor_key = None
encrypted = None

while pos < len(data):
    length = struct.unpack(">I", data[pos:pos + 4])[0]
    chunk_type = data[pos + 4:pos + 8]
    chunk_data = data[pos + 8:pos + 8 + length]

    if chunk_type == b"tEXt":
        name, value = chunk_data.split(b"\x00", 1)

        if name == b"XOR-Key":
            xor_key = bytes.fromhex(value.decode())

    elif chunk_type == b"tIGr":
        encrypted_length = struct.unpack(">I", chunk_data[:4])[0]
        encrypted = chunk_data[4:4 + encrypted_length]

    pos += 12 + length

plaintext = bytes(
    byte ^ xor_key[i % len(xor_key)]
    for i, byte in enumerate(encrypted)
)

print(plaintext.rstrip(b"\x00").decode())