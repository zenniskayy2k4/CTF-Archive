from scapy.all import rdpcap

# Đọc file pcap nhẹ mà bạn đã tách ra
packets = rdpcap('life.pcap')

# Tính toán delta time giữa các gói tin
deltas = [packets[i].time - packets[i-1].time for i in range(1, len(packets))]

bits = ""
for d in deltas:
    # Chấp nhận sai số nhỏ trong timing
    if 0.09 <= d <= 0.11:
        bits += "1"
    elif 0.005 <= d <= 0.02:
        bits += "0"

print(f"[+] Extracted {len(bits)} bits.")

flag = ""
# Chia thành các nhóm 8 bit
for i in range(0, len(bits), 8):
    byte_str = bits[i:i+8]
    
    if len(byte_str) == 8:
        # Đủ 8 bit: dịch phải 1 như cũ
        flag += chr(int(byte_str, 2) >> 1)
    else:
        # Nếu chỉ còn 7 bit (ở cuối file), chúng chính là giá trị ASCII luôn
        # Vì (int(byte_str + '0', 2) >> 1) cũng bằng int(byte_str, 2)
        flag += chr(int(byte_str, 2))

print(f"Flag: {flag}")