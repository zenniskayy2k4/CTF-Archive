#!/usr/bin/env python3
from pwn import *
import struct

context.log_level = 'debug'

# Khởi tạo kết nối (Thay đổi khi đánh remote)
p = remote('10.42.77.10', 1337)
# p = process('./brainA')

def rol8(val, shift):
    shift = shift % 8
    return ((val << shift) | (val >> (8 - shift))) & 0xFF

def build_packet(cmd_id, payload_bytes):
    packet = bytearray(256)
    
    # Header logic
    packet[0:2] = b'\x00\x10' # p[0] = 0x1000
    packet[2:4] = b'\x00\x00' # p[1] = 0x0000
    packet[4]   = cmd_id      # Command (1 or 2)
    packet[5]   = 0           # Byte 5 = 0
    
    # Checksum logic
    if cmd_id == 1:
        packet[6:8] = b'\x00\x44' # Checksum for cmd 1
    elif cmd_id == 2:
        packet[6:8] = b'\x00\x48' # Checksum for cmd 2
        
    # Inject Payload (starting at byte 8)
    for i, b in enumerate(payload_bytes):
        packet[8 + i] = b
        
    return bytes(packet)

def generate_crypto_payload():
    # Các giá trị hardcode trong binary (Little Endian)
    target_mem = struct.pack('<QQQQ', 
        0x6df5a19feffabd0f, 
        0xa369e82075dcb900, 
        0xb09c48e67bcdc469, 
        0xb4d18dc62b0ddc69
    )
    
    key = b"GibsonBrainCell"
    crypto_payload = bytearray()
    
    # Đảo ngược thuật toán XOR
    for i in range(32):
        char = key[i % 15]
        bVar1 = rol8(char, i % 8)
        crypto_payload.append(target_mem[i] ^ bVar1)
        
    return crypto_payload

print(p.recvuntil(b"'neural' network\n").decode())

# Bước 1: Đặt State = 1 (Gọi Command 2)
log.info("Step 1: Setting State to 1...")
p1_payload = b'\x01\x00'
p.send(build_packet(2, p1_payload))

# Bước 2: Bẻ khóa Crypto để set DAT_0010405c = 1 (Gọi Command 1)
log.info("Step 2: Solving Crypto to unlock DAT_0010405c")
p2_payload = bytearray(248)
p2_payload[0:15] = b"GibsonBrainCell"
p2_payload[32:64] = generate_crypto_payload() # Offset 0x28 - 8 = 32
p.send(build_packet(1, p2_payload))

# Bước 3: Đặt State = 2 (Gọi Command 2)
log.info("Step 3: Setting State to 2...")
p3_payload = b'\x02\x00'
p.send(build_packet(2, p3_payload))

# Bước 4: Xin Flag (Gọi Command 1)
log.info("Step 4: Requesting flag...")
p4_payload = b"GIZ_ME_FLAG_PLZ!\x00"
p.send(build_packet(1, p4_payload))

# Nhận flag
log.success("Flag extracted:")
print(p.recvall(timeout=2).decode())