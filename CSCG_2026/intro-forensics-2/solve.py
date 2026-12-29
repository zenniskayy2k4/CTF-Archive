from scapy.all import rdpcap, TCP, IP

def solve_forensics_2(pcap_file):
    # Đọc file pcap
    packets = rdpcap(pcap_file)
    
    # IP của hidden service (đã phân tích ở bước trước)
    target_ip = "45.142.177.160"
    
    flag_parts = []
    seen_ports = [] # Để tránh đếm trùng các gói tin gửi lại (retransmission)

    print(f"[*] Đang phân tích file: {pcap_file}...")

    for pkt in packets:
        # Kiểm tra nếu là gói tin TCP gửi ĐẾN IP mục tiêu
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            if pkt[IP].dst == target_ip:
                # Chúng ta tìm các gói SYN (bắt đầu gõ cửa - Port Knocking)
                if pkt[TCP].flags == 'S':
                    port = pkt[TCP].dport
                    
                    # Nếu cổng này chưa được xử lý (tránh duplicate)
                    if port not in seen_ports:
                        seen_ports.append(port)
                        
                        # Chuyển đổi số cổng (int) thành 2 ký tự ASCII
                        # Ví dụ: 17235 -> 0x4353 -> 'CS'
                        try:
                            # 2 bytes, big-endian (vì cổng TCP là 16-bit)
                            chars = port.to_bytes(2, byteorder='big').decode('ascii')
                            flag_parts.append(chars)
                            print(f"[+] Found Port: {port} -> Char: '{chars}'")
                        except Exception:
                            # Bỏ qua nếu port không phải mã ASCII hợp lệ
                            continue

    # Ghép các phần lại thành Flag hoàn chỉnh
    full_flag = "".join(flag_parts)
    print(f"FOUND FLAG: {full_flag}")

if __name__ == "__main__":
    # Thay tên file pcap của bạn vào đây
    solve_forensics_2('intro-forensics-2.pcapng')