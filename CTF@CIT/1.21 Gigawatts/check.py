import base64
import gzip

# Dán 5 chuỗi bạn quét được từ 5 mã QR vào đây
parts =[
    "1/5:H4sIAFb14mkC/+2dwW7TQBCGTeEAUvMOPVcIhbZQLrzLWpwQEheeAnGZfRqu4zdjZ3ZtJ5VTQpsljvP5sEnW6/H8f2ZX8q+Z9erVdfPjy7fPN3frm/u7m0/vPty/Tx8f3159Tb236/XtRmezurhsNo+1SAxB0tF6G1pvQ/RWorfpY2z3GL911SHHT3lVxm9f9a/jD4F6niyF0IZyHOrLZpcE0aipkc4a9VMSTihinhhhh4uYvbl+2hf7V2JIjbTWlFM77mpuJSfTH5oukqDpRzeDKVcvfjMZnRHjTQrmfLfOGu0yIzH7ap+pT62NdsZ9DGpU+ZnEWhpk8f/wJnZ5m9m1Dv82jn",
    "2/5:BT4+/ig/02gz4+n968LnO2+ftZJDz2RTrpPbLQcAa6EiQewp34KPfb/bBwS/1qf6aqs2UMqHWUKAtRituGXgylaufmxIIjDEP7uGy3AdcMCSwCFrDQB32AhT7oAywWAQt9gD0+fTE9UKbHz/SwGctjuT+rP1PQeWT8iUuA85S9DoW6cuDKKAupdDLInlODXcQwGaMoG65phDlQWHnyilMzCo0+H8OgWE1fbH45QaztWIQ+wAIW+qAPsNCHRcBiEbDQB9gTpc8zWmJO4+jOQ1I7s9zDvwuJtXMPe8Epq05DZtuOcByk45iHeRbTscOm8vydyGxrNZhynl0tCVZ2KvuaBfb8URLK",
    "3/5:8odYapaoSXaintwl/2Exyhqh3XDbpzEnjEUcsNAHWOiDPsBiEfoAC1jogz7AnjF9YgVskgWHgG52WrrZrMom90uN68sm2zBZotdXN7rkpGoyjs4ig7HyBN5OjMvalYau1Eymw6pJXSjV4KxYGWlwYVAylyW/tU9ztSuykSKxRi8RNT4Tr22iNljtqsnu1mWllKnf6ljNmdavLLKfFWUWkVaKJOiV217TnRySvIgEHUtN3XGNrNCAhT7AQh/0ARb6sAhYYgWw0AfY86AvP3erPbcfSxOjKPUUKyr3HT1VUbnjruLSW9kby9Q104FmwF/l+Rt1SG3rCgWubbFCYRH6AAtY6IM+wE",
    "4/5:IfFgGLRcBCH2AXTp94dZu1KGrL2uZt//GVg26qpHJHIaeEUkEpUfud+7Pnx6YwVp7BvXzZa5h2aIisUSzxWAQsYKEP+gALfdAHWCwCFvoAu3T6xEvfrGWjt/MpWN0eXznopuotd9x1qH0UCcOLGkRnIMZWnsBxfBfsduIcSxQrPBYBS6wAFvoAC33QB1gsAhb6ALts+nz/KN8yCk1tWZvAPbFg8/CxNlWwOa12yVDvGmV4T2iKTJ0BhZVnsIxvmh1eN6v9S25Z4lnisQhYLAIW+gALfdAHWCxCH2ABu1z6diTOsYvcGdW8Vo61qYLNabUrezX4GMpmiHNgsPIEloeJc23YlTjH",
    "5/5:Cs8KD32AxSJgoQ+w0Ad9gIU+LAKWWFmSaxOJc2hqi9hHjiRGYoPYmB1Ly1xd29XFZfPzd9OEpmm+X79pXlytXr5ufqUeO1bp+AMGZ7/D6bcAAA=="
]

# Tách tiền tố và ghép các chuỗi Base64 lại với nhau
full_b64 = ""
for part in parts:
    b64_str = part.split(':', 1)[1] # Cắt bỏ phần "1/5:", "2/5:"...
    full_b64 += b64_str

# Giải mã Base64 sang Bytes
compressed_data = base64.b64decode(full_b64)

# Giải nén GZIP
try:
    decompressed_data = gzip.decompress(compressed_data)
    print("Giải nén thành công! Nội dung là:\n")
    print(decompressed_data.decode('utf-8')) # Thường Flag sẽ là dạng text
except Exception as e:
    print("Lỗi giải nén:", e)
    # Nếu nội dung bên trong không phải text (ví dụ là 1 file ảnh), nó sẽ lưu ra file
    with open("output.bin", "wb") as f:
        f.write(decompressed_data)
    print("Đã lưu dữ liệu giải nén vào file output.bin")