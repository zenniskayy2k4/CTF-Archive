#!/usr/bin/env python3
from pwn import *
import struct

def ror64(val, r_bits):
    """64-bit Right Rotate"""
    return ((val >> r_bits) | (val << (64 - r_bits))) & 0xFFFFFFFFFFFFFFFF

# Load the binary
elf = ELF('./sst-fwsign')

# Addresses of the arrays used during validation
addr_kdf  = 0x448900
addr_mask = 0x448940

# Read the constants
fw_kdf_data = elf.read(addr_kdf, 48)
mask_data   = elf.read(addr_mask, 48)

fw_kdf = struct.unpack("<6Q", fw_kdf_data)
masks  = struct.unpack("<6Q", mask_data)

# Hardcoded constants recovered from the eBPF program
expected_bpf =[
    0x66185fcb3af43c42,
    0xfb9181fc9d741ac9,
    0xf6f76d94d5f19c7c,
    0x9623be0fa7985447,
    0xc801d5b2ee724650,
    0x9faaf86a914846ee
]

token = b""
arg3 = 0 # Running state initialized to 0

for i in range(6):
    # 1. Reverse ROL(val, 13)
    val = ror64(expected_bpf[i], 13)
    
    # 2. Reverse modular multiplication
    # fw_kdf[i] must be odd to have a modular inverse over 2**64
    inv_kdf = pow(fw_kdf[i], -1, 2**64)
    arg3_xor_arg2 = (val * inv_kdf) & 0xFFFFFFFFFFFFFFFF
    
    # 3. Recover arg2
    arg2 = arg3_xor_arg2 ^ arg3
    
    # 4. Reverse ROL(mask ^ token, 7)
    token_chunk = ror64(arg2, 7) ^ masks[i]
    token += struct.pack("<Q", token_chunk)
    
    # 5. Update the running state (arg3) with the eBPF output
    arg3 = arg3 ^ expected_bpf[i]

print(f"\n[+] Recovered Signing Token:\n\n    {token.decode('utf-8')}\n")