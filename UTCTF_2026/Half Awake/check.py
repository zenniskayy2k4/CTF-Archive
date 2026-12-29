import binascii
import re

# Dùng r""" để Python không báo lỗi các ký tự đặc biệt như \.
raw_hex_data = r"""
00000000  16 03 03 00 2a 63 6c 69  65 6e 74 5f 68 65 6c 6c   ....*cli ent_hell
00000010  6f 2d 69 73 68 5f 62 79  74 65 73 5f 5f 5f 41 67   o-ish_by tes___Ag
00000020  62 6f 67 62 6c 6f 73 68  69 65 5f 5f 5f            bogblosh ie___
0000002D  16 03 03 00 20 72 61 6e  64 6f 6d 69 7a 65 64 5f   .... ran domized_
0000003D  74 6c 73 5f 70 61 79 6c  6f 61 64 5f 62 6c 6f 63   tls_payl oad_bloc
0000004D  6b 5f 30 31 21                                     k_01!
00000052  16 03 03 00 20 72 61 6e  64 6f 6d 69 7a 65 64 5f   .... ran domized_
00000062  74 6c 73 5f 70 61 79 6c  6f 61 64 5f 62 6c 6f 63   tls_payl oad_bloc
00000072  6b 5f 30 32 21                                     k_02!
00000077  15 03 03 01 32 50 4b 03  04 14 00 00 00 08 00 aa   ....2PK. ........
00000087  ba 6b 5c eb 92 16 71 2e  00 00 00 29 00 00 00 0a   .k\...q. ...)....
00000097  00 00 00 73 74 61 67 65  32 2e 62 69 6e 01 29 00   ...stage 2.bin.).
000000A7  d6 ff 75 c3 66 db 61 d0  7b df 34 db 66 e8 61 c0   ..u.f.a. {.4.f.a.
000000B7  34 dc 33 e8 73 84 33 e8  74 df 33 e8 70 c5 30 c3   4.3.s.3. t.3.p.0.
000000C7  30 d4 30 db 5f c3 72 86  63 dc 7d 50 4b 03 04 14   0.0._.r. c.}PK...
000000D7  00 00 00 08 00 aa ba 6b  5c 9c fe 88 9d 2e 00 00   .......k \.......
000000E7  00 2e 00 00 00 0a 00 00  00 72 65 61 64 6d 65 2e   ........ .readme.
000000F7  74 78 74 05 c1 41 0e 00  10 0c 04 c0 bb 57 ec d7   txt..A.. .....W..
00000107  84 8d f6 a0 a4 1a d2 df  9b b1 15 e0 a5 67 88 da   ........ .....g..
00000117  80 d0 09 3d a0 35 cf 1d  ec 08 21 4e 9d c4 ab 59   ...=.5.. ..!N...Y
00000127  3e 50 4b 01 02 14 03 14  00 00 00 08 00 aa ba 6b   >PK..... .......k
00000137  5c eb 92 16 71 2e 00 00  00 29 00 00 00 0a 00 00   \...q... .)......
00000147  00 00 00 00 00 00 00 00  00 80 01 00 00 00 00 73   ........ .......s
00000157  74 61 67 65 32 2e 62 69  6e 50 4b 01 02 14 03 14   tage2.bi nPK.....
00000167  00 00 00 08 00 aa ba 6b  5c 9c fe 88 9d 2e 00 00   .......k \.......
00000177  00 2e 00 00 00 0a 00 00  00 00 00 00 00 00 00 00   ........ ........
00000187  00 80 01 56 00 00 00 72  65 61 64 6d 65 2e 74 78   ...V...r eadme.tx
00000197  74 50 4b 05 06 00 00 00  00 02 00 02 00 70 00 00   tPK..... .....p..
000001A7  00 ac 00 00 00 00 00                               .......
"""

def extract_zip_v2(hex_data):
    # 1. Tách từng dòng và chỉ lấy phần Hex ở giữa (bỏ offset và ascii)
    hex_pairs = []
    for line in hex_data.strip().split('\n'):
        # Dùng regex tìm tất cả các cặp Hex (2 ký tự)
        # Cách này sẽ lấy cả offset, nhưng chúng ta sẽ tìm PK sau nên không sao
        found = re.findall(r'[0-9a-fA-F]{2}', line)
        # Giả sử format chuẩn: 8 ký tự đầu là offset, sau đó là 16 byte hex
        # Chúng ta chỉ lấy 16 byte hex từ vị trí thứ 4 (vì re.findall tách 8 ký tự offset thành 4 cặp hex)
        if len(found) > 4:
            hex_pairs.extend(found[4:20])

    # 2. Chuyển thành bytes
    binary_data = binascii.unhexlify("".join(hex_pairs))

    # 3. Tìm Magic Bytes PK (50 4b 03 04)
    zip_header = b'\x50\x4b\x03\x04'
    start_pos = binary_data.find(zip_header)

    if start_pos != -1:
        zip_content = binary_data[start_pos:]
        with open("final_flag.zip", "wb") as f:
            f.write(zip_content)
        print(f"[+] Thanh cong! Tim thay ZIP tai offset: {start_pos}")
        print("[*] Da luu file: final_flag.zip")
    else:
        print("[-] Van khong tim thay PK. Hay kiem tra lai du lieu dau vao.")

extract_zip_v2(raw_hex_data)