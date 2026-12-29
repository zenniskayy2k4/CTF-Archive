import hashlib
import random
import requests

SEED = 566805
SESSION_ID = "1afff1bc-cb45-45cf-8dc3-4ccc185eb018"
SERVER_BASE = "https://cheat-or-not-cheat-production.up.railway.app"

def get_flag():
    # 1. Reset trạng thái random giống hệt game 
    random.seed(SEED)
    proof = str(SEED) # [cite: 1071]
    
    # 2. Tính toán 4 ống khởi đầu 
    for _ in range(4):
        h = random.randint(40, 320)
        data = f"{proof}_{h}"
        proof = hashlib.sha256(data.encode()).hexdigest()
        
    # 3. Mô phỏng vòng lặp tick (Cần 2408 ticks để đạt 25 điểm) [cite: 1081-1091]
    # Logic: Cứ mỗi 88 ticks thì gọi randint một lần
    total_ticks = 2408
    for t in range(1, total_ticks + 1):
        if t % 88 == 0:
            h = random.randint(40, 320)
            data = f"{proof}_{h}"
            proof = hashlib.sha256(data.encode()).hexdigest()
            
    print(f"[*] Generated Proof: {proof}")

    # 4. Gửi payload tới server để lấy token [cite: 1198]
    payload = {
        "session_id": SESSION_ID,
        "score": 25,
        "ticks": total_ticks,
        "proof": proof
    }
    
    print("[*] Requesting flag token...")
    r = requests.post(f"{SERVER_BASE}/request_flag_link", json=payload)
    
    if r.status_code == 200:
        token = r.json().get("one_time_token")
        print(f"[+] Success! Token: {token}")
        
        # 5. Tải ảnh flag về [cite: 1201]
        img_url = f"{SERVER_BASE}/get_flag_image?token={token}"
        img_data = requests.get(img_url).content
        with open("flag_reward.png", "wb") as f:
            f.write(img_data)
        print("[!] Flag image saved as 'flag_reward.png'")
    else:
        print(f"[-] Failed: {r.text}")

if __name__ == "__main__":
    get_flag()