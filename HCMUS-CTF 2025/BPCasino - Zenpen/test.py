from pwn import *
import sys

HOST = 'chall.blackpinker.com'
PORT = 33153
M1 = b'a'*15 + b'\x01'  # Padded plaintext cho lần 0

while True:
    try:
        print("Trying new connection...")
        r = remote(HOST, PORT, timeout=5)
        R1_ref = None

        for i in range(111):
            if i == 0:  # Lần 0: gửi 15 byte 'a'
                r.sendlineafter(b"Plaintext (hex) ", b'a'*15)
                resp_hex = r.recvline().strip().decode()
                resp = bytes.fromhex(resp_hex)
                r.sendlineafter(b"Guess what? ", b'1')
                fb = r.recvline()
                
                if b'lucky' in fb:
                    print("Round 0 failed")
                    break
                else:
                    R1_ref = resp  # Lưu ciphertext tham chiếu
                    print("Round 0 passed")

            elif i == 1:  # Lần 1: gửi 15 byte 'b'
                r.sendlineafter(b"Plaintext (hex) ", b'b'*15)
                resp_hex = r.recvline().strip().decode()
                resp = bytes.fromhex(resp_hex)
                r.sendlineafter(b"Guess what? ", b'1')
                fb = r.recvline()
                
                if b'lucky' in fb:
                    print("Round 1 failed")
                    break
                else:
                    print("Round 1 passed")

            else:  # Lần 2-110: gửi 32 byte duy nhất
                unique_block = i.to_bytes(16, 'big')
                pt = M1 + unique_block
                r.sendlineafter(b"Plaintext (hex) ", pt.hex().encode())
                resp_hex = r.recvline().strip().decode()
                resp = bytes.fromhex(resp_hex)
                
                # Đoán dựa trên so sánh với R1_ref
                guess = 1 if len(resp) >= 16 and resp[:16] == R1_ref else 0
                r.sendlineafter(b"Guess what? ", str(guess).encode())
                fb = r.recvline()
                
                if b'lucky' in fb:
                    print(f"Round {i} failed")
                    break
                elif b'Congrats' in fb:  # Thành công!
                    print(fb.decode())
                    r.close()
                    sys.exit(0)
                else:
                    print(f"Round {i} passed")
        
        r.close()
    except EOFError:
        print("EOFError, retrying...")
        try: r.close()
        except: pass
    except Exception as e:
        print(f"Error: {e}")
        try: r.close()
        except: pass