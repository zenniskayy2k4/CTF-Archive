from scapy.all import *
import base62

print("[*] Đang đọc file PCAP (sẽ mất một lúc vì file khá lớn)...")
packets = rdpcap('Krasnodar.pcap')

final_data = b""
count = 0

print("[*] Đang giải mã từng gói tin...")
for pkt in packets:
    # Chỉ lấy các gói tin có chứa Raw Payload
    if Raw in pkt:
        try:
            # Lấy data và decode thành chuỗi
            payload = pkt[Raw].load.decode('utf-8', errors='ignore')
            
            # Bỏ qua ngay các gói tin chứa rác "Noise data"
            if "Noise data" in payload:
                continue
            
            # Xóa khoảng trắng, dấu xuống dòng
            clean_payload = payload.replace('\n', '').replace('\r', '').replace(' ', '')
            
            # GIẢI MÃ BASE62 CHO TỪNG GÓI TIN (Rất nhẹ và cực nhanh)
            if len(clean_payload) > 0:
                decoded_chunk = base62.decodebytes(clean_payload)
                final_data += decoded_chunk
                count += 1
                
        except Exception as e:
            # Bỏ qua nếu gói tin bị lỗi format
            continue

print(f"[*] Đã bóc tách và giải mã thành công {count} mảnh ghép!")

# Ghi ra file hoàn chỉnh
with open('flag_final.bin', 'wb') as f:
    f.write(final_data)

print("[+] Đã lưu kết quả vào 'flag_final.bin'. Hãy dùng lệnh 'file' để kiểm tra!")