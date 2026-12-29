import random

payload = "35101021a8r432431nisli89itp1304654316e1t4785939f5xr2l87h8887n1nii25630wrfujy8rlir05m57242l14l9918740y9rc9920v9e35ws39066l107907e0027493ok1g06k69y0ma7rjw8s3n82d618957r3kgit871931mfv2h7wp6m1f10o"
dec_num = int(payload, 36)
raw_bytes = dec_num.to_bytes((dec_num.bit_length() + 7) // 8, 'big')

# 1. Khởi tạo bộ sinh số ngẫu nhiên với Hạt giống 677
random.seed(677)

# 2. Sinh ra một Keystream có độ dài đúng bằng 123 bytes
keystream = bytearray(random.getrandbits(8) for _ in range(len(raw_bytes)))

# 3. Phá mã bằng cách XOR dữ liệu thô với Keystream (Thử cả chiều xuôi và chiều ngược)
decrypted_forward = bytearray(b ^ k for b, k in zip(raw_bytes, keystream))
decrypted_reverse = bytearray(b ^ k for b, k in zip(raw_bytes[::-1], keystream))

print("--- THỬ NGHIỆM PRNG SEED 677 ---")
try:
    print("[+] Đọc xuôi:")
    print(decrypted_forward.decode('utf-8'))
except:
    pass

try:
    print("\n[+] Đọc ngược (Staring back at you):")
    print(decrypted_reverse.decode('utf-8'))
except:
    pass