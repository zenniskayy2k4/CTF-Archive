import base64
import socket
import re
from Crypto.Cipher import ChaCha20

# THỬ KEY TỪ CÁC BINARY KHÁC NẾU KEY HIỆN TẠI KHÔNG RA FLAG
KEY = b"7Kj2mPx9LwR4nQvT1hYc3bFz8dAeU6sG" 
NONCE = b"X3kW7nR9mPq2"
DEVICE_ID = "ce4f626b"
HOST = "espilon.net"
PORT = 33816

def crypt(data):
    cipher = ChaCha20.new(key=KEY, nonce=NONCE)
    return cipher.encrypt(data)

def build_agent_msg(dev_id, msg_type, req_id, payload_bytes):
    # Field 1: device_id (1), Field 2: type (2), Field 4: request_id (4), Field 5: payload (5)
    res = b"\x0a" + bytes([len(dev_id)]) + dev_id.encode()
    res += b"\x10" + bytes([msg_type])
    if req_id:
        res += b"\x22" + bytes([len(req_id)]) + req_id.encode()
    if payload_bytes:
        res += b"\x2a" + bytes([len(payload_bytes)]) + payload_bytes
    return res

def pwn():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        
        # BƯỚC 1: Gửi INFO
        info_msg = build_agent_msg(DEVICE_ID, 0, None, DEVICE_ID.encode())
        s.sendall(base64.b64encode(crypt(info_msg)) + b"\n")
        
        # BƯỚC 2: Nhận Token
        raw_res = s.recv(4096).strip()
        dec_res = crypt(base64.b64decode(raw_res))
        token = re.findall(r'[a-f0-9]{32}', dec_res.decode(errors='ignore'))[0]
        print(f"[*] Token: {token}")
        
        # BƯỚC 3: Gửi CMD_RESULT với payload là DEVICE_ID (Raw Bytes)
        # Theo Tachibana: "payload must contain the device_id (as raw bytes)"
        final_msg = build_agent_msg(DEVICE_ID, 4, token, DEVICE_ID.encode())
        s.sendall(base64.b64encode(crypt(final_msg)) + b"\n")
        
        # BƯỚC 4: Nhận Flag
        flag_res = s.recv(4096).strip()
        if flag_res:
            print(f"[!!!] FLAG: {crypt(base64.b64decode(flag_res)).decode(errors='ignore')}")

if __name__ == "__main__":
    pwn()