import struct
from pwn import *
from base64 import b64encode, b64decode

# --- THUẬT TOÁN SHA-1 THUẦN (Để thực hiện Length Extension) ---
def left_rotate(n, b):
    return ((n << b) | (n >> (32 - b))) & 0xffffffff

def sha1_padding(msg_len):
    """Tạo padding đúng chuẩn SHA-1 cho một độ dài thông điệp nhất định (tính theo byte)"""
    padding = b'\x80'
    padding += b'\x00' * ((56 - (msg_len + 1) % 64) % 64)
    padding += struct.pack('>Q', msg_len * 8)
    return padding

def sha1_compress(state, block):
    """Thực hiện một bước nén block 64-byte của SHA-1"""
    w = list(struct.unpack('>16I', block))
    for i in range(16, 80):
        w.append(left_rotate(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1))
    
    a, b, c, d, e = state
    for i in range(80):
        if 0 <= i <= 19:
            f = (b & c) | ((~b) & d)
            k = 0x5A827999
        elif 20 <= i <= 39:
            f = b ^ c ^ d
            k = 0x6ED9EBA1
        elif 40 <= i <= 59:
            f = (b & c) | (b & d) | (c & d)
            k = 0x8F1BBCDC
        elif 60 <= i <= 79:
            f = b ^ c ^ d
            k = 0xCA62C1D6
        
        a, b, c, d, e = (left_rotate(a, 5) + f + e + k + w[i]) & 0xffffffff, \
                        a, left_rotate(b, 30), c, d
    return [(x + y) & 0xffffffff for x, y in zip(state, [a, b, c, d, e])]

def sha1_extension_attack(old_mac, key_len, old_data, extra_data):
    """Thực hiện tấn công: tính MAC mới và dữ liệu mới kèm padding"""
    # Đảm bảo dữ liệu đầu vào là bytes
    if isinstance(old_data, str): old_data = old_data.encode('latin1')
    if isinstance(extra_data, str): extra_data = extra_data.encode('latin1')

    # 1. Phục hồi trạng thái (A, B, C, D, E) từ hash cũ
    state = list(struct.unpack('>5I', bytes.fromhex(old_mac)))
    
    # 2. Tính toán độ dài của block cũ (bao gồm key + data + padding)
    padding1 = sha1_padding(key_len + len(old_data))
    
    # Độ dài hiện tại sau khi đã có padding 1 là bội số của 64 bytes
    current_total_len = key_len + len(old_data) + len(padding1)
    
    # 3. Hash phần dữ liệu mới (extra_data) từ trạng thái đã phục hồi
    # Tạo padding cho phần thông điệp mới (tính tổng độ dài bao gồm cả phần cũ)
    padding2 = sha1_padding(current_total_len + len(extra_data))
    
    # Ghép thông điệp mới và padding mới để xử lý
    msg_to_process = extra_data + padding2
    
    for i in range(0, len(msg_to_process), 64):
        state = sha1_compress(state, msg_to_process[i:i+64])
    
    new_mac = ''.join(f'{x:08x}' for x in state)
    # Dữ liệu mới gửi lên server bao gồm: data_cũ + padding1 + extra_data
    new_data = old_data + padding1 + extra_data
    return new_mac, new_data

# --- PHẦN KẾT NỐI SERVER ---
host = 'etfpb323qsexfzhjxsrreikakl-1024-intro-crypto-2.challenge.cscg.live'
port = 443

def solve():
    # Kết nối qua SSL
    r = remote(host, port, ssl=True)

    # 1. Register lấy token mẫu
    r.sendlineafter(b"choice: ", b"1")
    r.sendlineafter(b"name? ", b"hacker")
    r.sendlineafter(b"animal? ", b"dog")
    
    r.recvuntil(b"access token: ")
    token_b64 = r.recvline().decode().strip()
    print(f"[*] Token gốc (B64): {token_b64}")
    
    # Parse token
    token_raw = b64decode(token_b64)
    data_part, mac_part = token_raw.split(b"|mac=")
    original_mac = mac_part.decode("latin1")
    original_data = data_part.decode("latin1")
    
    print(f"[*] Original MAC: {original_mac}")
    
    # 2. Thực hiện Attack
    # KEY = token_hex(16) -> chuỗi hex tạo ra dài 32 ký tự
    key_len = 32 
    extra = "|admin=true"
    
    new_mac, new_data = sha1_extension_attack(original_mac, key_len, original_data, extra)
    
    # Tạo token giả mạo theo định dạng server mong muốn
    # forged_token = base64(data + "|mac=" + new_mac)
    forged_token_raw = new_data + b"|mac=" + new_mac.encode("latin1")
    forged_token_b64 = b64encode(forged_token_raw).decode("latin1")
    
    print(f"[*] Forged Token: {forged_token_b64}")

    # 3. Gửi token để lấy Flag (Lựa chọn 3: Show flag)
    r.sendlineafter(b"choice: ", b"3")
    r.sendlineafter(b"Enter access token: ", forged_token_b64.encode())
    
    # Đọc tất cả phản hồi còn lại
    print("\n[+] Đang đợi Flag...")
    response = r.recvall(timeout=2).decode()
    print(response)

if __name__ == "__main__":
    solve()