hex_words = """
84ea cc57 4906 d24c cebd 93a2 3508 b04d
8b8f 8731 bc5a 0675 8a39 4143 b443 9ec3
030b b014 7066 5c34 2c18 b151 cb44 823d
""".split()

def decode_word(h):
    x = int(h, 16) & 0x7fff  # lấy 15 bit thấp

    # Hamming(15,11), position 1 là MSB
    bits = [0] + [(x >> (15 - pos)) & 1 for pos in range(1, 16)]

    syndrome = 0
    for p in [1, 2, 4, 8]:
        parity = 0
        for pos in range(1, 16):
            if pos & p:
                parity ^= bits[pos]
        if parity:
            syndrome |= p

    # radiation làm flip 1 bit, syndrome chỉ ra bit cần sửa
    if syndrome:
        bits[syndrome] ^= 1

    data_positions = [3, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15]
    return ''.join(str(bits[pos]) for pos in data_positions)

bitstream = ''.join(decode_word(h) for h in hex_words)

flag = ''.join(
    chr(int(bitstream[i:i+8], 2))
    for i in range(0, len(bitstream), 8)
)

print(flag)