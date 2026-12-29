import requests

# Thông tin từ đề bài
seed = "0562f96357c66550dc23550ae3ebd52e16a332bb15fa05dcab93b6a6b05f2d2f"
url = "https://hackforachangeruntime.vercel.app/api/slum-pinpoint"

# Danh sách tọa độ phân tích được từ OSINT (A, B, C)
coords = [
    {"lat": 19.0439, "lon": 72.8564},    # Photo A: Dharavi, Mumbai, India
    {"lat": -1.3167, "lon": 36.7833},    # Photo B: Kibera, Nairobi, Kenya
    {"lat": -22.9886, "lon": -43.2483}   # Photo C: Rocinha, Rio de Janeiro, Brazil
]

params = {
    "seed": seed,
    "action": "verify"
}

json_payload = {
    "coords": coords
}

print("[*] Đang gửi tọa độ lên hệ thống để xác thực...")
response = requests.post(url, params=params, json=json_payload)
data = response.json()

print(f"[*] Phản hồi từ Server:\n{data}")

if 'survey_token' in data:
    print("\n[+] 🎉 XÁC THỰC THÀNH CÔNG! (Tất cả tọa độ đều lệch dưới 5km)")
    print(f"PROOF CODE: {data['survey_token']}")
else:
    print("\n[-] Thất bại, hãy kiểm tra lại khoảng cách trong phản hồi từ server.")