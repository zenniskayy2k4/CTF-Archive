import os
import subprocess
import hashlib
import random
from Crypto.Cipher import AES, ARC4, DES, DES3

print("=== HỆ THỐNG ĐỈNH CAO: TRÍCH XUẤT VÀ GIẢI MÃ TOÀN DIỆN ===")

try:
    out = subprocess.check_output("tshark -r challenge.pcap -T fields -e tcp.stream", shell=True)
    streams = set([x.strip() for x in out.decode().split() if x.strip()])
except Exception as e:
    print("Lỗi Tshark:", e)
    exit()

print(f"[*] Đã nhận diện {len(streams)} luồng dữ liệu.")

# Toàn bộ mật khẩu lấy được từ PCAP
passwords =[
    b"IcyFl1pp3r$2026", b"kr1ll_supp1y", b"s0uth_p0le_99", b"sn0wfl4ke#1", 
    b"c0ld_st0rage!", b"fr33z3_fr4m3", b"m4rch_0f_p3ngu1ns", b"p@ssw0rd123", 
    b"1ce_1ce_b4by", b"arctic2026", b"f1sh_l0ver"
]

# Chế tạo kho Key khổng lồ
keys_dict = {}
for p in passwords:
    keys_dict[f"Raw:{p}"] = p
    keys_dict[f"Raw+NL:{p}"] = p + b"\n"
    keys_dict[f"MD5:{p}"] = hashlib.md5(p).digest()
    keys_dict[f"MD5_NL:{p}"] = hashlib.md5(p + b"\n").digest()
    keys_dict[f"SHA256_16:{p}"] = hashlib.sha256(p).digest()[:16]
    keys_dict[f"SHA256_32:{p}"] = hashlib.sha256(p).digest()
    keys_dict[f"Pad16:{p}"] = p.ljust(16, b'\x00')
    keys_dict[f"Pad32:{p}"] = p.ljust(32, b'\x00')

# Đặc sản CTF: Khóa mã hóa tạo từ hàm Random của Python
for p in passwords:
    random.seed(p)
    keys_dict[f"PyRand:{p}"] = bytes([random.randint(0, 255) for _ in range(10000)])
    random.seed(p.decode(errors='ignore'))
    keys_dict[f"PyRand_Str:{p}"] = bytes([random.randint(0, 255) for _ in range(10000)])

for ts in[1776585640, 1776585622, 1776585617, 1776585606]:
    random.seed(ts)
    keys_dict[f"PyRand_TS:{ts}"] = bytes([random.randint(0, 255) for _ in range(10000)])

# Nhận diện định dạng File (Magic Bytes)
magics = {
    b"PK\x03\x04": "zip", b"%PDF": "pdf", b"\x89PNG": "png", 
    b"\x1f\x8b\x08": "gz", b"\xff\xd8\xff": "jpg", b"\x7fELF": "elf",
    b"Rar!\x1a\x07": "rar", b"{\"": "json", b"Salted__": "enc"
}

def analyze_and_save(pt, desc, stream_id, direction):
    if not pt or len(pt) < 16: return False
    
    # Quét Magic Bytes ở đầu file và ở vị trí 16 (đề phòng dính IV)
    for offset in [0, 16]:
        chunk = pt[offset:]
        for magic, ext in magics.items():
            if chunk.startswith(magic):
                fname = f"Found_S{stream_id}_{direction}_{ext.upper()}.{ext}"
                with open(fname, "wb") as f: f.write(chunk)
                print(f"\n[🏆 BINGO] TÌM THẤY TÀI LIỆU {ext.upper()}!")
                print(f"  - Luồng: {stream_id} ({direction})")
                print(f"  - Cách giải: {desc}")
                print(f"  - Đã lưu file: {fname} (Hãy mở file này ra xem!)")
                return True
                
    # Quét cờ Flag dạng Text
    text = pt.lower()
    if b"flag{" in text or b"kubstu{" in text or b"t-ctf{" in text:
        print(f"\n[🚩 BINGO] TÌM THẤY FLAG TRỰC TIẾP!")
        print(f"  - Luồng: {stream_id} ({direction})")
        print(f"  - Cách giải: {desc}")
        idx = text.find(b"kubstu{")
        if idx == -1: idx = text.find(b"flag{")
        if idx == -1: idx = text.find(b"t-ctf{")
        print("  =>", pt[max(0, idx-5):idx+100].decode(errors='ignore'))
        return True
        
    return False

# Bắt đầu duyệt qua 134 luồng
for s in streams:
    cmd = f"tshark -r challenge.pcap -q -z follow,tcp,raw,{s}"
    try:
        raw_out = subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL).decode()
    except: continue
    
    lines = raw_out.split("\n")
    node0, node1 = "", ""
    started = False
    
    for line in lines:
        if line.startswith("Node 1:"): 
            started = True; continue
        if started:
            if line.startswith("="): break
            stripped = line.strip()
            if not stripped: continue
            if all(c in "0123456789abcdefABCDEF" for c in stripped):
                if line.startswith("\t"): node1 += stripped
                else: node0 += stripped
            
    payloads =[]
    if node0: payloads.append(("Client", bytes.fromhex(node0)))
    if node1: payloads.append(("Server", bytes.fromhex(node1)))
    
    for direction, actual_data in payloads:
        # Cắt Header xác thực "PASS:" để không làm hỏng cấu trúc AES
        if b"PASS:" in actual_data:
            idx = actual_data.find(b"\n")
            if idx != -1: actual_data = actual_data[idx+1:]
        if b"ACK:OK" in actual_data:
            idx = actual_data.find(b"\n")
            if idx != -1: actual_data = actual_data[idx+1:]
            
        if len(actual_data) < 32 or b"HTTP/1" in actual_data or b"220 Penguin" in actual_data:
            continue
            
        for k_name, k in keys_dict.items():
            # 1. Random XOR Của Python
            if k_name.startswith("PyRand"):
                key_stream = k[:len(actual_data)]
                pt = bytes([a ^ b for a, b in zip(actual_data, key_stream)])
                analyze_and_save(pt, f"Python Random XOR ({k_name})", s, direction)
                continue
                
            # 2. XOR Cơ Bản
            pt = bytes([actual_data[i] ^ k[i%len(k)] for i in range(len(actual_data))])
            analyze_and_save(pt, f"XOR ({k_name})", s, direction)
            
            # 3. RC4
            try: analyze_and_save(ARC4.new(k).decrypt(actual_data), f"RC4 ({k_name})", s, direction)
            except: pass
            
            # 4. AES Các loại
            if len(k) in [16, 24, 32]:
                try: analyze_and_save(AES.new(k, AES.MODE_ECB).decrypt(actual_data), f"AES-ECB ({k_name})", s, direction)
                except: pass
                
                try: analyze_and_save(AES.new(k, AES.MODE_CBC, bytes(16)).decrypt(actual_data), f"AES-CBC IV=0 ({k_name})", s, direction)
                except: pass
                
                if len(actual_data) > 16:
                    iv = actual_data[:16]
                    ct = actual_data[16:]
                    try: analyze_and_save(AES.new(k, AES.MODE_CBC, iv).decrypt(ct), f"AES-CBC IV=Head ({k_name})", s, direction)
                    except: pass
                    try: analyze_and_save(AES.new(k, AES.MODE_CFB, iv).decrypt(ct), f"AES-CFB IV=Head ({k_name})", s, direction)
                    except: pass
                    try: analyze_and_save(AES.new(k, AES.MODE_CTR, nonce=iv[:8]).decrypt(actual_data[8:]), f"AES-CTR Nonce=8 ({k_name})", s, direction)
                    except: pass

print("\n[OK] Hoàn tất quét toàn bộ hệ thống.")