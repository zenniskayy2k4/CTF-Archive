from pwn import *
import hashlib

# --- Thông số secp256k1 ---
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

def sha256_int(msg_hex):
    return int(hashlib.sha256(bytes.fromhex(msg_hex)).hexdigest(), 16)

def inverse(a, m):
    return pow(a, -1, m)

def solve():
    io = remote('nonce-rewind.ctf.fr13nds.team', 31337)
    
    log.info("Đang gửi 50 lệnh sign cùng lúc (Pipelining) để ép server trùng mili-giây...")
    
    # Chuẩn bị payload chứa 50 lệnh sign
    payload = b""
    messages = []
    for i in range(1, 51):
        msg = f"{i:02x}" # Tạo message: 01, 02, 03... 32
        messages.append(msg)
        payload += f"sign {msg}\n".encode()
    
    # Gửi toàn bộ trong một nhát
    io.sendafter(b"tsg> ", payload)
    
    signatures = {}
    collision = None
    
    log.info("Đang chờ server trả về kết quả và quét tìm Nonce Reuse...")
    
    for i in range(50):
        io.recvuntil(b"r = ")
        r = int(io.recvline().strip(), 16)
        io.recvuntil(b"s = ")
        s = int(io.recvline().strip(), 16)
        io.recvuntil(b"trace = ")
        trace = io.recvline().strip().decode()
        
        # Tiêu thụ dấu nhắc lệnh cho lần lặp tiếp theo
        io.recvuntil(b"tsg> ")
        
        # Kiểm tra xem có r nào bị lặp lại không
        if r in signatures:
            log.success(f"BINGO! Phát hiện trùng Nonce tại thông điệp '{messages[i]}' và '{signatures[r]['msg']}'")
            log.success(f"Trace lúc đó: {trace}")
            collision = (signatures[r], {'msg': messages[i], 'r': r, 's': s})
            break # Tìm thấy rồi thì dừng lại luôn
        else:
            signatures[r] = {'msg': messages[i], 'r': r, 's': s}
            
    if not collision:
        log.error("Chưa ép được trùng thời gian. Vui lòng chạy lại script một lần nữa!")
        return
        
    # --- Trúng mánh! Bắt đầu tính Private Key (d) ---
    sig1, sig2 = collision
    h1 = sha256_int(sig1['msg'])
    h2 = sha256_int(sig2['msg'])
    r = sig1['r']
    s1 = sig1['s']
    s2 = sig2['s']
    
    # Tính k = (h1 - h2) / (s1 - s2) mod N
    k = ((h1 - h2) * inverse((s1 - s2) % N, N)) % N
    
    # Tính d = (s1 * k - h1) / r mod N
    d = ((s1 * k - h1) * inverse(r, N)) % N
    
    log.success(f"Private Key (d): {hex(d)}")
    
    # --- Giả mạo chữ ký Admin ---
    admin_msg = "676976655f6d655f666c6167"
    h_admin = sha256_int(admin_msg)
    s_admin = (inverse(k, N) * (h_admin + r * d)) % N
    
    log.info("Đang gửi chữ ký giả mạo Admin Ticket...")
    io.sendline(f"verify {admin_msg} {hex(r)[2:]} {hex(s_admin)[2:]}".encode())
    
    print("\n[+] KẾT QUẢ TỪ SERVER:")
    print(io.recvline().decode())
    io.interactive()

if __name__ == "__main__":
    solve()