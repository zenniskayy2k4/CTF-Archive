from scapy.all import rdpcap, UDP

print("[*] Đang đọc file pcap gốc...")
packets = rdpcap('chall.pcap')

chunks = {}

for p in packets:
    # Chỉ lấy luồng dữ liệu loud
    if UDP in p and p['IP'].src == '192.168.1.100':
        payload = bytes(p[UDP].payload)
        
        # Kiểm tra xem có Custom Header của tác giả không
        if payload.startswith(b'BTAV'):
            # Lấy 4 byte làm Số thứ tự (Big Endian)
            seq_num = int.from_bytes(payload[4:8], byteorder='big')
            
            # Cắt bỏ 8 byte đầu (BTAV + Seq), chỉ lấy 592 byte dữ liệu thực
            data = payload[8:]
            
            # Lưu khối dữ liệu vào từ điển với khóa là số thứ tự
            chunks[seq_num] = data

print(f"[*] Tìm thấy {len(chunks)} khối dữ liệu. Đang tiến hành ghép nối...")

# Duyệt theo thứ tự tự nhiên (0, 1, 2...) để ghép nối
sorted_data = b''
for i in sorted(chunks.keys()):
    sorted_data += chunks[i]

# Ghi ra file nhị phân hoàn chỉnh
with open('final_secret_file.bin', 'wb') as f:
    f.write(sorted_data)

print("[+] Thành công! Hãy chạy 'file final_secret_file.bin' để xem định dạng thật.")