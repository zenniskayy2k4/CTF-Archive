import struct
import binascii

try:
    from unicorn import *
    from unicorn.arm64_const import *
    from Crypto.Cipher import AES
except ImportError:
    print("Vui lòng cài đặt: pip install unicorn pycryptodome")
    exit(1)

print("[*] Đang khởi tạo Unicorn Engine và Load module...")
with open('tetris.bin', 'rb') as f:
    code = f.read()

# Setup Unicorn ARM64
mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

# Map vùng nhớ chứa code tetris.bin (2MB)
BASE = 0x100000
mu.mem_map(BASE, 2 * 1024 * 1024)
mu.mem_write(BASE, code)

# Đẩy Stack ra xa để tránh lỗi UC_ERR_MAP
STACK = 0x800000 
mu.mem_map(STACK - 0x20000, 0x40000)
sp = STACK - 0x10000
mu.reg_write(UC_ARM64_REG_SP, sp)
mu.reg_write(UC_ARM64_REG_X21, sp + 0x1b0)

# Khởi tạo 16 bytes Hash State ban đầu của Tetris
mu.mem_write(sp + 0x2b0, struct.pack('<I', 0x811c9dc5))
mu.mem_write(sp + 0x2b4, struct.pack('<I', 0x6c8e9cf5))
mu.mem_write(sp + 0x2b8, struct.pack('<I', 0x243f6a88))
mu.mem_write(sp + 0x2bc, struct.pack('<I', 0x85a308d3))

# Lấy 16 nước đi chuẩn từ offset 0x738
moves = code[0x738:0x738 + 48]

print("[*] Đang dùng Unicorn để Hash 16 khối Tetris...")
for i in range(16):
    p_type = moves[i*3]
    p_rot = moves[i*3 + 1]
    p_x = moves[i*3 + 2]
    
    mu.mem_write(sp + 0x278, struct.pack('<I', p_type))
    mu.mem_write(sp + 0x27c, struct.pack('<I', p_rot))
    mu.mem_write(sp + 0x280, struct.pack('<I', p_x))
    mu.mem_write(sp + 0x284, struct.pack('<I', i))
    
    mu.emu_start(BASE + 0x5244, BASE + 0x5358)
    mu.emu_start(BASE + 0x575c, BASE + 0x5b34)

# Đọc lại Tetris Hash State
h1 = struct.unpack('<I', mu.mem_read(sp + 0x2b0, 4))[0]
h2 = struct.unpack('<I', mu.mem_read(sp + 0x2b4, 4))[0]
h3 = struct.unpack('<I', mu.mem_read(sp + 0x2b8, 4))[0]
h4 = struct.unpack('<I', mu.mem_read(sp + 0x2bc, 4))[0]
print(f"[+] Tetris Hash State: {h1:08x} {h2:08x} {h3:08x} {h4:08x}")

# === HÀM HASH TÁI TẠO BẰNG PYTHON ===
def hash_val(h1, h2, h3, h4, val):
    val &= 0xffffffff
    h1 = ((val ^ h1) * 0x1000193) & 0xffffffff
    t = (val + h2 + (h1 >> 7)) & 0xffffffff
    h2 = (t * 0x85ebca6b) & 0xffffffff
    t2 = ((h3 * 0x40) & 0xffffffff) + 0x9e3779b9 + (h3 >> 2) + h2
    h3 = (t2 & 0xffffffff) ^ h3
    t3 = (h3 + (val * 0xc2b2ae35) & 0xffffffff) & 0xffffffff
    rot = ((h4 >> 27) | ((h4 << 5) & 0xffffffff)) & 0xffffffff
    h4 = t3 ^ rot
    return h1, h2, h3, h4

# Trạng thái trung gian (State Adjustment)
h1 = (h1 ^ 0x6d8faa35) * 0x1000193 & 0xffffffff
h2 = (h2 + 0x6d8faa35 + (h1 >> 7)) * 0x85ebca6b & 0xffffffff
t2 = ((h3 * 0x40) & 0xffffffff) + 0x9e3779b9 + (h3 >> 2) + h2
h3 = (t2 & 0xffffffff) ^ h3
t3 = (h3 + 0xd74842f9) & 0xffffffff
rot = ((h4 >> 27) | ((h4 << 5) & 0xffffffff)) & 0xffffffff
h4 = t3 ^ rot

ciphertext = code[0x768:0x768+32]

# Các địa chỉ tĩnh (Static Stubs) được Hardcode trong bảng GOT của tetris.bin
static_pointers =[0x00018000, 0x0000a154, 0x0000a160, 0x0000a148, 0x0000a184]

# Các Base Address khả dĩ khi PongoOS nạp Module này vào RAM (iOS A10)
load_bases =[
    0x0,            # Module không bị rebase
    0x800000000,    # Base chuẩn của A10
    0x810000000,
    0x100000000     # Base ảo
]

# Các byte đệm XNU Kernel phổ biến trước chuỗi "Darwin Kernel Version"
paddings =[
    b'\x00' * 15,
    b'\n' + b'\x00'*14,
    b'RELEASE_ARM64_T', # Cắt từ chuỗi release của T8010
]
for i in range(256):
    paddings.append(bytes([i]) + b'\x00'*14)

print("[*] Đang vét cạn AES Key với các cấu hình môi trường...")
found = False

for load_base in load_bases:
    for pad in paddings:
        kh1, kh2, kh3, kh4 = 0xb620abd4, 0xec506d1c, 0xd08a255e, 0x2cc8a6e9
        
        # 1. Hash 15 bytes đệm của Kernel XNU
        for i in range(15):
            val = i * 0x100 + pad[i]
            kh1, kh2, kh3, kh4 = hash_val(kh1, kh2, kh3, kh4, val)
            
        # 2. Hash 5 con trỏ (Đã tính Load Base)
        for ptr_offset in static_pointers:
            actual_ptr = load_base + ptr_offset
            ptr_low = actual_ptr & 0xffffffff
            ptr_high = (actual_ptr >> 32) & 0xffffffff
            kh1, kh2, kh3, kh4 = hash_val(kh1, kh2, kh3, kh4, ptr_low)
            kh1, kh2, kh3, kh4 = hash_val(kh1, kh2, kh3, kh4, ptr_high)
            
        # 3. Kết hợp Kernel Hash vào Tetris Hash
        th1, th2, th3, th4 = h1, h2, h3, h4
        kh_bytes = struct.pack('<IIII', kh1, kh2, kh3, kh4)
        for i in range(16):
            val = i * 0x100 + kh_bytes[i]
            th1, th2, th3, th4 = hash_val(th1, th2, th3, th4, val)
            
        # 4. Giải mã AES ECB
        final_key = struct.pack('<IIII', th1, th2, th3, th4)
        cipher = AES.new(final_key, AES.MODE_ECB)
        pt = cipher.decrypt(ciphertext)
        
        # Kiểm tra Flag Format
        if b'BKISC{' in pt:
            print(f"\n[+] TÌM THẤY FLAG!!! 🎉")
            print(f"[+] Load Base: {hex(load_base)}")
            print(f"[+] AES Key:   {final_key.hex()}")
            print(f"[+] Flag:      {pt.decode('utf-8', 'ignore').strip()}")
            found = True
            break
    if found:
        break

if not found:
    print("\n[-] Bruteforce không thành công. Chuỗi đệm XNU có thể là một chuỗi đặc thù khác.")