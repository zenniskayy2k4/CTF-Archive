import base64

# Ghép tên thư mục (a2) và tên file lạ
encoded_str = "a2FzaGlDVEZ7bDM0bl9nMTdfMW43M3JuNGw1fQo="

try:
    decoded_bytes = base64.b64decode(encoded_str)
    flag = decoded_bytes.decode('utf-8')
    print(f"Kết quả giải mã: {flag}")
except Exception as e:
    print(f"Lỗi: {e}")