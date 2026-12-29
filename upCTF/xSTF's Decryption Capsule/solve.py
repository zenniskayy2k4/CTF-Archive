from pwn import *
import sys

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def get_intermediate_batch(r, c, block_idx):
    intermediate = bytearray(16)
    for i in range(15, -1, -1):
        pad_val = 16 - i
        
        # 1. Chuẩn bị sẵn 256 trường hợp cho byte thứ i
        payloads =[]
        for b in range(256):
            iv = bytearray(16)
            for j in range(i + 1, 16):
                iv[j] = intermediate[j] ^ pad_val
            iv[i] = b
            payloads.append((iv + c).hex().encode())
        
        # 2. Bắn CÙNG LÚC 256 payloads lên server để né delay mạng (Batching)
        r.sendline(b'\n'.join(payloads))
        
        # 3. Đọc về CÙNG LÚC 256 kết quả
        valid_b =[]
        for b in range(256):
            res = r.recvuntil(b'>')
            # Nếu padding hợp lệ, server sẽ trả về câu "you ain't got lil bro" thay vì "Padding is incorrect"
            if b"incorrect" not in res.lower():
                valid_b.append(b)
        
        # Xử lý kết quả trả về
        if len(valid_b) == 0:
            print(f"[-] Lỗi: Không tìm thấy byte nào hợp lệ tại vị trí {i} của block {block_idx}")
            exit(1)
        elif len(valid_b) == 1:
            intermediate[i] = valid_b[0] ^ pad_val
        else:
            # Xử lý False-Positive: Có > 1 byte hợp lệ (thường gặp khi pad_val = 1)
            correct_b = None
            for vb in valid_b:
                iv = bytearray(16)
                for j in range(i + 1, 16):
                    iv[j] = intermediate[j] ^ pad_val
                iv[i] = vb
                if i > 0:
                    iv[i-1] ^= 1 # Lật bit ở trước để phá vỡ false positive
                
                r.sendline((iv + c).hex().encode())
                res = r.recvuntil(b'>')
                if b"incorrect" not in res.lower():
                    correct_b = vb
                    break
            
            if correct_b is None:
                print(f"[-] Lỗi: Không tìm thấy byte hợp lệ sau khi double-check ở vị trí {i}")
                exit(1)
            intermediate[i] = correct_b ^ pad_val
            
        print(f"[+] Found byte {i:02d}: {intermediate[i]:02x} -> Intermediate block {block_idx}: {intermediate.hex()}")
        
    return bytes(intermediate)

def solve(host, port):
    # Tắt log rác của pwntools giúp console mượt hơn
    context.log_level = 'info'
    r = remote(host, int(port))
    
    r.recvuntil(b'Awaiting hex-encoded transmission...')
    r.recvuntil(b'>')
    
    target_pt = b"xSTF is the best portuguese CTF team :P"
    
    # Tính toán độ dài đệm và đệm thêm PKCS#7
    pad_len = 16 - (len(target_pt) % 16)
    target_pt += bytes([pad_len] * pad_len)
    
    blocks = [target_pt[i:i+16] for i in range(0, len(target_pt), 16)]
    C3 = b'\x00' * 16
    
    print(f"[*] Target Plaintext (padded): {target_pt}")
    print("[*] Đang sử dụng kĩ thuật Batching Padding Oracle Attack để tăng tốc...")
    
    # Block 3
    print("\n[*] Đang tìm intermediate cho Block 3 (C3)...")
    I3 = get_intermediate_batch(r, C3, 3)
    C2 = xor(I3, blocks[2])
    print(f"[=] C2: {C2.hex()}")
    
    # Block 2
    print("\n[*] Đang tìm intermediate cho Block 2 (C2)...")
    I2 = get_intermediate_batch(r, C2, 2)
    C1 = xor(I2, blocks[1])
    print(f"[=] C1: {C1.hex()}")
    
    # Block 1
    print("\n[*] Đang tìm intermediate cho Block 1 (C1)...")
    I1 = get_intermediate_batch(r, C1, 1)
    IV = xor(I1, blocks[0])
    print(f"[=] IV: {IV.hex()}")
    
    final_payload = (IV + C1 + C2 + C3).hex().encode()
    print("\n[+] Final Forged Payload:", final_payload.decode())
    
    r.sendline(final_payload)
    
    print("\n[+] Kết quả từ server:")
    try:
        # Gói trọn phần in kết quả khi hàm giải thành công
        res = r.recvall(timeout=3).decode().strip()
        if "Yeah it is!" in res:
            idx = res.find("Yeah it is!")
            print("🎉 " + res[idx:])
        else:
            print(res)
    except Exception as e:
        print("Lỗi nhận flag:", e)

if __name__ == "__main__":
    HOST = '46.225.117.62' 
    PORT = 30017
    solve(HOST, PORT)