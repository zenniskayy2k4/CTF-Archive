targets = [0xfd91b66d4b8b11, 0xe661491544fdb8, 0x10fc69e6442ef55, 0xf680346b31a222]
chars = [None] * 32
for i in range(4):
    val = targets[i]
    for k in range(7, -1, -1):
        chars[i + 4*k] = chr(val % 131)
        val //= 131
print("".join(chars))