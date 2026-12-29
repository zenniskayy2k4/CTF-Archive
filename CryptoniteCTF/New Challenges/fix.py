# Script thử giải mã file private.key
with open("private.key", "rb") as f:
    data = bytearray(f.read())

# Cách 1: Thử XOR toàn bộ nội dung (trừ byte header đầu tiên) với 0xFE
# vì 0xFA (250) ^ 0xFE = 0x04 (version đúng)
fixed_xor = bytearray([data[0], data[1]]) + bytearray([b ^ 0xFE for b in data[2:]])

# Cách 2: Thử phép NOT bitwise (nếu NOT(0xFA) ra version 5 - PGP v5)
fixed_not = bytearray([~b & 0xFF for b in data])

with open("fixed_key.asc", "wb") as f:
    f.write(fixed_xor) # Thử lần lượt các cách