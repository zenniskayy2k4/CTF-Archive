import socket

# BACnet/IP Who-Is (thô) để tìm Device ID
# BVLC: 81 0a 00 0c | NPDU: 01 20 ff ff 00 ff | APDU: 10 08
payload = bytes.fromhex("810a000c0120ffff00ff1008")
target = ("espilon.net", 32944)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5)

print(f"Đang gửi Who-Is tới {target}...")
sock.sendto(payload, target)

try:
    data, addr = sock.recvfrom(1024)
    print(f"Phản hồi từ {addr}: {data.hex()}")
    # Thông tin Device ID nằm ở cuối gói tin I-Am
    # Thường là 3 byte cuối cùng trong phần Object Identifier
except socket.timeout:
    print("Không nhận được phản hồi. Thử kiểm tra lại kết nối mạng.")