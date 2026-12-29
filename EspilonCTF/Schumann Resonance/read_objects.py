import socket
import struct

def read_prop_pkt(obj_type, obj_inst, prop_id):
    obj_id_encoded = (obj_type << 22) | obj_inst
    apdu = b'\x00\x01\x0c\x0c' + struct.pack('>I', obj_id_encoded)
    if prop_id < 256:
        apdu += b'\x19' + struct.pack('B', prop_id)
    else:
        apdu += b'\x1a' + struct.pack('>H', prop_id)
    npdu = b'\x01\x04'
    bvlc = b'\x81\x0a' + struct.pack('>H', len(apdu) + len(npdu) + 4)
    return bvlc + npdu + apdu

TARGET = ("espilon.net", 32977)
DEVICE_ID = 783 # <--- CẬP NHẬT ID TỪ BƯỚC 1 VÀO ĐÂY
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.8)

print(f"--- Đang quét mọi Property trên Device {DEVICE_ID} ---")

# Thử đọc Property 62 (Property_List) trước
# Nếu thành công, nó sẽ trả về danh sách các ID hợp lệ
for p_id in range(1000):
    pkt = read_prop_pkt(8, DEVICE_ID, p_id)
    sock.sendto(pkt, TARGET)
    try:
        data, _ = sock.recvfrom(2048)
        # Bỏ qua lỗi 911f (Unknown Property)
        if "911f" not in data.hex():
            print(f"[!] Property {p_id} có dữ liệu!")
            raw = data[15:]
            print(f"    Hex: {raw.hex()}")
            try:
                content = raw.decode('ascii', errors='ignore')
                print(f"    Text: {content}")
                if "ESPILON" in content:
                    print("\n>>> FOUND FLAG! <<<")
                    break
            except: pass
    except: continue