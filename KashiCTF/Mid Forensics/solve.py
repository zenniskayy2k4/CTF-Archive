import scapy.all as scapy

packets = scapy.rdpcap('ttl_stego.pcap')
bits = ""
for pkt in packets:
    if pkt.haslayer(scapy.IP) and pkt.haslayer(scapy.ICMP):
        # Chỉ lấy gói tin Request (type 8)
        if pkt[scapy.ICMP].type == 8:
            bits += "0" if pkt[scapy.IP].ttl == 64 else "1"

flag = "".join(chr(int(bits[i:i+8], 2)) for i in range(0, len(bits), 8))
print(flag)