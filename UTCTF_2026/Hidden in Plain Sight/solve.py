import urllib.parse

# Chuỗi URL encoded bạn lấy được
encoded_str = "Hidden%20%F3%A0%81%B5%F3%A0%81%B4%F3%A0%81%A6%F3%A0%81%AC%F3%A0%81%A1%F3%A0%81%A7%F3%A0%81%BB%F3%A0%80%B1%F3%A0%81%AE%F3%A0%81%B6%F3%A0%80%B1%F3%A0%81%B3%F3%A0%80%B1%F3%A0%81%A2%F3%A0%81%AC%F3%A0%80%B3%F3%A0%81%9F%F3%A0%81%B5%F3%A0%81%AE%F3%A0%80%B1%F3%A0%81%A3%F3%A0%80%B0%F3%A0%81%A4%F3%A0%80%B3%F3%A0%81%BDin%20Plain%20Sight"

# 1. Giải mã URL thành chuỗi Unicode
decoded_str = urllib.parse.unquote(encoded_str)

flag = ""
for char in decoded_str:
    cp = ord(char)
    # Kiểm tra nếu ký tự nằm trong dải E0000 - E007F
    if 0xE0000 <= cp <= 0xE007F:
        # Lấy mã ASCII bằng cách trừ đi E0000
        flag += chr(cp - 0xE0000)

print(f"Flag: {flag}")