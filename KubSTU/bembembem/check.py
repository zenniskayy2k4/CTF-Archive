# solve.py
import sys

file_path = 'bembembem.mp4'
output_path = 'chest.zip'
# Key từ metadata (vid_md5)
key = b'6899efc8f52bffb08c5ac45deee24f64' 

try:
    with open(file_path, 'rb') as f:
        data = f.read()
except FileNotFoundError:
    print(f"[-] Không tìm thấy file {file_path}")
    sys.exit()

# Tìm vị trí bắt đầu của file ZIP bị XOR (chuỗi "fs:=")
magic_marker = b'fs:='
start_idx = data.find(magic_marker)

if start_idx != -1:
    print(f"[+] Tìm thấy payload ẩn tại offset: {start_idx} (Hex: {hex(start_idx)})")
    payload = data[start_idx:]
    
    print("[+] Đang tiến hành giải mã XOR...")
    # Giải mã bằng XOR
    decrypted = bytearray()
    for i in range(len(payload)):
        decrypted.append(payload[i] ^ key[i % len(key)])
        
    # Lưu kết quả thành file ZIP
    with open(output_path, 'wb') as out:
        out.write(decrypted)
        
    print(f"[+] DONE! Đã xuất file thành công: {output_path}")
    print(f"[+] Byte đầu tiên của file (phải là PK..): {decrypted[:4]}")
else:
    print("[-] Không tìm thấy chuỗi đánh dấu. File có thể bị lỗi.")