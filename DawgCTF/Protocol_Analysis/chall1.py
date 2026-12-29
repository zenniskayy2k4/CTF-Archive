import requests

# Địa chỉ server server
BASE_URL = "https://protocols.live"

def solve_challenge_1():
    # --- BƯỚC 1: Khởi tạo thử thách (Challenge 1) ---
    # Gửi request POST đến /model/1 để lấy conn_id
    print("[*] Đang khởi tạo Challenge 1...")
    init_resp = requests.post(f"{BASE_URL}/model/1")
    
    if init_resp.status_code != 200:
        print("[-] Không thể kết nối server. Hãy kiểm tra lại URL.")
        return

    data = init_resp.json()
    conn_id = data.get("conn_id")
    print(f"[+] Đã lấy được conn_id: {conn_id}")

    # --- BƯỚC 2: Nhận tin nhắn từ Alice ---
    # Theo kịch bản, Alice là người "send" trước. 
    # Ta gửi một request trống đến /alice để "kích hoạt" và nhận tin nhắn cô ấy gửi đi.
    print("[*] Đang đợi Alice gửi tin nhắn...")
    alice_resp = requests.post(f"{BASE_URL}/alice", json={
        "conn_id": conn_id,
        "content": "" # Gửi content trống để nhận tin nhắn đầu tiên của Alice
    })
    
    alice_message = alice_resp.json().get("content")
    print(f"[ Alice ] gửi: {alice_message}")

    # --- BƯỚC 3: Chuyển tiếp tin nhắn của Alice cho Bob ---
    # Bob đang đợi nhận (recv) tin nhắn đó. 
    # Khi Bob nhận đúng tin nhắn, Bob sẽ phản hồi (send) lại Flag.
    print("[*] Đang chuyển tiếp tin nhắn cho Bob...")
    bob_resp = requests.post(f"{BASE_URL}/bob", json={
        "conn_id": conn_id,
        "content": alice_message # Chuyển nguyên văn tin nhắn của Alice sang
    })

    bob_reply = bob_resp.json().get("content")
    print(f"[ Bob ] phản hồi: {bob_reply}")

    # --- BƯỚC 4: Kiểm tra kết quả ---
    if "DawgCTF" in bob_reply:
        print("\n" + "="*30)
        print(f" THÀNH CÔNG! Flag của bạn là: {bob_reply}")
        print("="*30)
    else:
        print("[-] Chưa lấy được Flag. Có thể có lỗi trong quá trình chuyển tiếp.")

if __name__ == "__main__":
    solve_challenge_1()