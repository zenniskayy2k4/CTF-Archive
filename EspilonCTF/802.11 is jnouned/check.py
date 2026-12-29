from scapy.all import rdpcap

pkts = rdpcap('wokwi.pcap')
router_mac = "24:0a:c4:00:01:11"

print("--- Đang trích xuất Flag từ các địa chỉ MAC lạ ---")

unique_dsts = []
for p in pkts:
    if p.addr2 == router_mac:
        dst = p.addr1 # Destination MAC
        if dst != "ff:ff:ff:ff:ff:ff" and dst != "22:22:22:22:22:22":
            if dst not in unique_dsts:
                unique_dsts.append(dst)
                # Chuyển MAC Hex sang ASCII
                bytes_mac = bytes.fromhex(dst.replace(":", ""))
                ascii_mac = "".join([chr(b) if 32 <= b <= 126 else "." for b in bytes_mac])
                print(f"Time: {p.time:.3f}s | MAC: {dst} | ASCII: {ascii_mac}")