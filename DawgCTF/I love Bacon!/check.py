from scapy.all import rdpcap, DNS
import base64

# Bảng mã Bacon chuẩn 26 ký tự
bacon_dict = {
    'AAAAA': 'A', 'AAAAB': 'B', 'AAABA': 'C', 'AAABB': 'D', 'AABAA': 'E',
    'AABAB': 'F', 'AABBA': 'G', 'AABBB': 'H', 'ABAAA': 'I', 'ABAAB': 'J',
    'ABABA': 'K', 'ABABB': 'L', 'ABBAA': 'M', 'ABBAB': 'N', 'ABBBA': 'O',
    'ABBBB': 'P', 'BAAAA': 'Q', 'BAAAB': 'R', 'BAABA': 'S', 'BAABB': 'T',
    'BABAA': 'U', 'BABAB': 'V', 'BABBA': 'W', 'BABBB': 'X', 'BBAAA': 'Y',
    'BBAAB': 'Z'
}

def decode_bacon(bit_string):
    res = ""
    for i in range(0, len(bit_string) - 4, 5):
        chunk = bit_string[i:i+5]
        res += bacon_dict.get(chunk, '?')
    return res

pcap = rdpcap('dns_c2.pcap')
queries = []
tx_ids = []

for packet in pcap:
    if packet.haslayer(DNS) and packet[DNS].qr == 0:
        qname = packet[DNS].qd.qname.decode('utf-8')
        subdomain = qname.split('.')[0]
        queries.append(subdomain)
        tx_ids.append(packet[DNS].id)

full_str = "".join(queries)

# 1. Bacon qua Chữ cái (A) / Số (B)
bacon_alnum = "".join(['A' if c.isalpha() else 'B' for c in full_str])
print(f"[1] Chữ/Số    : {decode_bacon(bacon_alnum)[:80]}...")

# 2. Bacon qua In hoa (A) / In thường (B)
bacon_case = "".join(['A' if c.isupper() else 'B' for c in full_str if c.isalpha()])
print(f"[2] Hoa/Thường: {decode_bacon(bacon_case)[:80]}...")

# 3. Bacon qua DNS Transaction ID (Chẵn=A, Lẻ=B)
bacon_txid = "".join(['A' if tid % 2 == 0 else 'B' for tid in tx_ids])
print(f"[3] TX ID     : {decode_bacon(bacon_txid)[:80]}...")

# 4. Bacon qua Độ dài Subdomain (Chẵn=A, Lẻ=B)
bacon_len = "".join(['A' if len(q) % 2 == 0 else 'B' for q in queries])
print(f"[4] Độ dài    : {decode_bacon(bacon_len)[:80]}...")

# 5. Giải mã chuỗi Base32 và check Binary
try:
    padding = '=' * ((8 - len(full_str) % 8) % 8)
    decoded = base64.b32decode(full_str + padding)
    
    # Chuyển raw bytes thành chuỗi nhị phân (0=A, 1=B)
    binary_str = "".join([f"{b:08b}" for b in decoded])
    bacon_bin = binary_str.replace('0', 'A').replace('1', 'B')
    print(f"[5] Binary    : {decode_bacon(bacon_bin)[:80]}...")
    
    # Ghi ra file để phân tích file system (nếu có)
    with open("dump.bin", "wb") as f:
        f.write(decoded)
    print("\n[+] Đã lưu Base32 payload ra file 'dump.bin'.")
except Exception as e:
    print("\n[-] Lỗi xử lý Base32:", e)