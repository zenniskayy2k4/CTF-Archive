import hashlib

# 1. Cấu hình Salt
salt_base = "KnightCTF_2026_s@lt"

# 2. Hash mục tiêu

target_hashes = [
    "781011edfb2127ee5ff82b06bb1d2959", # 00: _
    "4cf891e0ddadbcaae8e8c2dc8bb15ea0", # 01: L
    "d06d0cbe140d0a1de7410b0b888f22b4", # 02: 0
    "d44c9a9b9f9d1c28d0904d6a2ee3e109", # 03: T
    "e20ab37bee9d2a1f9ca3d914b0e98f09", # 04: S
    "d0beea4ce1c12190db64d10a82b96ef8", # 05: _
    "ac87da74d381d253820bcf4e5f19fcea", # 06: o
    "ce3f3a34a04ba5e5142f5db272b6cb1f", # 07: F
    "13843aca227ef709694bbfe4e5a32203", # 08: _
    "ca19a4c4eb435cb44d74c1e589e51a10", # 09: b
    "19edec8e46bdf97e3018569c0a60baa3", # 10: R
    "972e078458ce3cb6e32f795ff4972718", # 11: u
    "071824f6039981e9c57725453e005beb", # 12: T
    "66cd6098426b0e69e30e7fa360310728", # 13: E
    "f78d152df5d277d0ab7d25fb7d1841f3", # 14: _
    "dba3a36431c4aaf593566f7421abaa22", # 15: f
    "8820bbdad85ebee06632c379231cfb6b", # 16: o
    "722bc7cde7d548b81c5996519e1b0f0f", # 17: R
    "c2862c390c830eb3c740ade576d64773", # 18: C
    "94da978fe383b341f9588f9bab246774", # 19: E
    "bea3bb724dbd1704cf45aea8e73c01e1", # 20: _
    "ade2289739760fa27fd4f7d4ffbc722d", # 21: ??? (Missing)
    "3cd0538114fe416b32cdd814e2ee57b3", # 22: P
]

def md5(txt):
    return hashlib.md5(txt.encode()).hexdigest()

# Dùng Full ASCII printable (từ 32 đến 126) để không sót ký tự nào
charset = [chr(i) for i in range(32, 127)] 

flag_content = ""

print("Re-scanning...")
for index, target in enumerate(target_hashes):
    found = False
    for char in charset:
        candidate = f"{salt_base}{index}{char}"
        if md5(candidate) == target:
            flag_content += char
            # In ra ngay khi tìm thấy để check
            if index == 21:
                print(f"[!!!] FOUND INDEX 21: '{char}'")
            found = True
            break
    if not found:
        flag_content += "?"

print("\n" + "="*50)
print(f"RAW CONTENT: {flag_content}")
print(f"SUBMIT FLAG: KCTF{{{flag_content}}}")
print("="*50)