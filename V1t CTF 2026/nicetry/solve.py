from pathlib import Path
import hashlib
import re

hive = Path("NTUSER.DAT").read_bytes()

# Deleted key FILETIME:
# nk at physical 0x1840b8
filetime_le = bytes.fromhex("80acbfefb194db01")

# Deleted vk payload, physical-offset sorted:
# 0x184020 -> d0
# 0x184040 -> 3e
# 0x184060 -> 17
# 0x184080 -> cb
payload = b"d03e17cb"

# Hidden slack after Cfg data cell:
# data cell at 0x184160, declared 12 bytes, real cell 128 bytes
slack = hive[0x184170:0x184170 + 112]

stream = b""
ctr = 0
while len(stream) < len(slack):
    stream += hashlib.sha256(
        filetime_le + payload + ctr.to_bytes(4, "little")
    ).digest()
    ctr += 1

pt = bytes(c ^ k for c, k in zip(slack, stream))
print("[stage1]", pt)

m = re.search(rb"not-the-flag-([A-Za-z0-9]+)", pt)
suffix = m.group(1).decode()

alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
n = 0
for ch in suffix:
    n = n * 62 + alphabet.index(ch)

decoded = n.to_bytes((n.bit_length() + 7) // 8, "big")
print("[stage2]", decoded)

flag = re.search(rb"V1T\{[^}]+\}", decoded).group(0).decode()
print("[flag]", flag)