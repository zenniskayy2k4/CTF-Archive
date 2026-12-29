import struct

def solve_stage(magic_const, q1, i1, i2, i3, i4, q2):
    # Đóng gói dữ liệu theo chuẩn Little-Endian: Q = 8 bytes, I = 4 bytes
    raw_data = struct.pack('<QIIIIQ', q1, i1, i2, i3, i4, q2)
    
    fragment = bytearray(32)
    for i in range(32):
        # Tính toán key cho từng byte theo công thức lấy từ C
        key = ((i * 0x11) + magic_const) & 0xFF
        fragment[i] = raw_data[i] ^ key
        
    return fragment.hex()

# Dữ liệu hardcoded trích xuất từ cấu trúc stack của từng Stage
print("Stage 6 Fragment:", solve_stage(0x09, 0x1337651afe211d6c, 0x3c4616cd, 0xafd49311, 0x827002b5, 0xacc4bdbb, 0xa50d43d947fd5f9f))
print("Stage 7 Fragment:", solve_stage(0x26, 0x559d8797a3cd04e3, 0xa5629bbe, 0xa7e2bc58, 0xdce1da00, 0xd69016b4, 0xb3cb0a1c4e40e0a0))
print("Stage 8 Fragment:", solve_stage(0x43, 0x6631bb9c2e715e3e, 0x6932b56f, 0xf7a6b7bb, 0x9b0a930e, 0x2fa26607, 0x8c63030328be53bc))
print("Stage 9 Fragment:", solve_stage(0x60, 0x9bca8e41da194ac4, 0x03c3a31c, 0x472c1274, 0x474afbff, 0xe65cb35e, 0xb4fa7b6500038971))

target = [0x31, 0x24, 0xDC, 0xFA, 0x25, 0x2C, 0xE4, 0xC5]
stage2_token = ""

for i in range(8):
    A = (i * 0x11 + 0x6D) & 0xFF
    B = (0x13 + i * 7) & 0xFF
    val = (target[i] - B) & 0xFF
    input_char = A ^ val
    stage2_token += chr(input_char)

print("Stage 2 Token:", stage2_token)