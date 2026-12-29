import struct
import re
from scapy.all import rdpcap, Dot11, Dot11QoS, Dot11WEP
from scapy.layers.l2 import LLC
from scapy.layers.inet import UDP
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

# ==========================================
# CÁC KHÓA (KEYS) TỪ PHÂN TÍCH
# ==========================================
CCMP_KEY = bytes.fromhex("c61075856042f408fdf28f3cfb1c3598")
SESSION_KEY = bytes.fromhex("46701531e44cdf9d85864c42c4ad24a2")

def decrypt_custom_ccmp(pkt):
    """
    Tự động bóc tách lớp mã hóa 802.11 CCMP bằng cách dùng trực tiếp AES-CTR
    để bypass các lỗi xác thực AAD của mạng ad-hoc Nintendo.
    """
    if not pkt.haslayer(Dot11) or pkt.type != 2:
        return None
    if (pkt[Dot11].FCfield & 0x40) == 0: # Không có bit Protected
        return None

    a2 = pkt[Dot11].addr2
    if not a2: return None
    a2_bytes = bytes.fromhex(a2.replace(':', ''))

    # Lấy priority (TID)
    priority = pkt[Dot11QoS].TID & 0x0F if pkt.haslayer(Dot11QoS) else 0

    # Lấy dữ liệu CCMP (Scapy thường parse nhầm thành Dot11WEP vì không có key)
    if pkt.haslayer(Dot11WEP):
        ccmp_raw = bytes(pkt[Dot11WEP])
    else:
        ccmp_raw = bytes(pkt[Dot11QoS].payload) if pkt.haslayer(Dot11QoS) else bytes(pkt[Dot11].payload)

    if len(ccmp_raw) < 16:
        return None

    # Phân tích CCMP Header (8 bytes)
    pn0, pn1 = ccmp_raw[0], ccmp_raw[1]
    pn2, pn3, pn4, pn5 = ccmp_raw[4:8]
    pn_bytes = bytes([pn5, pn4, pn3, pn2, pn1, pn0])

    # Tạo Nonce 13-byte theo chuẩn RFC 3610
    nonce = bytes([priority]) + a2_bytes + pn_bytes
    
    # Tạo Counter Block cho AES-CTR (Bắt đầu từ 1 cho payload)
    iv = bytes([0x01]) + nonce + bytes([0x00, 0x01])
    ciphertext_with_mic = ccmp_raw[8:]

    # Giải mã AES-CTR (Bỏ qua khâu verify MIC)
    cipher = Cipher(algorithms.AES(CCMP_KEY), modes.CTR(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    plaintext_with_mic = decryptor.update(ciphertext_with_mic) + decryptor.finalize()

    # Cắt bỏ 8 bytes MIC ở đuôi để lấy payload sạch (LLC Header)
    return plaintext_with_mic[:-8]

def solve_challenge(pcap_file):
    print(f"[*] Đang nạp {pcap_file}...")
    packets = rdpcap(pcap_file)
    aesgcm = AESGCM(SESSION_KEY)
    stream_1_chunks = {}
    
    print("[*] Bắt đầu ép giải mã (Brute-Decrypt) CCMP và phân tích Pia Protocol...")
    
    for pkt in packets:
        # Bước 1: Hack bóc lớp Wi-Fi CCMP
        llc_payload = decrypt_custom_ccmp(pkt)
        if not llc_payload: continue
        
        # Bước 2: Ép dữ liệu vào cấu trúc LLC/IP/UDP
        try:
            p_llc = LLC(llc_payload)
            if UDP not in p_llc: continue
            udp_payload = bytes(p_llc[UDP].payload)
        except:
            continue
            
        if len(udp_payload) < 36: continue
            
        # Bước 3: Giải mã tầng Pia GCM
        pia_header = udp_payload[:0x14]
        ciphertext = udp_payload[0x14:]
        
        nonce = pia_header[:12]
        aad = pia_header
        
        try:
            decrypted_pia = aesgcm.decrypt(nonce, ciphertext, aad)
            protocol_type = struct.unpack(">H", pia_header[0x0C:0x0E])[0]
            
            # Giao thức Stream Broadcast (0x0081)
            if protocol_type == 0x0081:  
                if decrypted_pia[0] == 1: # Stream ID 1
                    chunk_idx = struct.unpack(">H", decrypted_pia[2:4])[0]
                    stream_1_chunks[chunk_idx] = decrypted_pia[8:]
        except:
            pass # Bỏ qua nếu tag GCM không khớp

    if not stream_1_chunks:
        print("[-] Vẫn không lấy được dữ liệu. Kiểm tra lại Pcap hoặc Keys.")
        return

    print(f"[+] Giải mã thành công {len(stream_1_chunks)} phân mảnh UDP.")
    print("[*] Đang lắp ráp file level và tìm cờ...")
    
    assembled_file = b"".join(stream_1_chunks[k] for k in sorted(stream_1_chunks.keys()))
    match = re.search(rb'dach2026\{.*?\}', assembled_file)
    
    if match:
        print("\n" + "="*50)
        print(f"[+] BINGO! Flag của bạn: {match.group(0).decode()}")
        print("="*50 + "\n")
    else:
        print("[-] Không tìm thấy chuỗi cờ bằng regex. Đã lưu file 'level_output.bin'.")
        with open("level_output.bin", "wb") as f: f.write(assembled_file)

if __name__ == "__main__":
    # Đọc trực tiếp từ file gốc luôn!
    solve_challenge("capture.pcapng")