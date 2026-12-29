from scapy.all import rdpcap, IP, TCP

pkts = rdpcap('mahashamshan_2.pcap')
tcp_data = []

for p in pkts:
    if IP in p and TCP in p and p[IP].dst == "172.31.0.1":
        payload = bytes(p[TCP].payload)
        if len(payload) == 4:
            char = chr(payload[0])
            
            # Chúng ta sẽ thu thập mọi giá trị có thể làm index
            # 1. IP Identification (ip.id)
            # 2. TTL (ip.ttl)
            # 3. Urgent Pointer (tcp.urgptr)
            # 4. Giá trị thô của trường Flags + Offset (16 bit)
            
            # Lấy 16 bit tại offset 6 của IP header (Flags + Offset)
            raw_flags_offset = (p[IP].flags.value << 13) | p[IP].frag
            
            tcp_data.append({
                'char': char,
                'id': p[IP].id,
                'ttl': p[IP].ttl,
                'urg': p[TCP].urgptr,
                'raw_off': raw_flags_offset,
                'time': p.time
            })

# 1. Thử sắp xếp theo TTL (Thường dùng để giấu index trong bài Forensic khó)
ttl_sorted = "".join([x['char'] for x in sorted(tcp_data, key=lambda k: k['ttl'])])
print(f"Sorted by TTL: {ttl_sorted}")

# 2. Thử sắp xếp theo IP ID (Lần này kiểm tra kỹ hơn)
id_sorted = "".join([x['char'] for x in sorted(tcp_data, key=lambda k: k['id'])])
print(f"Sorted by IP ID: {id_sorted}")

# 3. Thử sắp xếp theo Raw Flags/Offset
off_sorted = "".join([x['char'] for x in sorted(tcp_data, key=lambda k: k['raw_off'])])
print(f"Sorted by Raw Offset: {off_sorted}")