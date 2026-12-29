import requests

BASE_URL = "https://protocols.live"

def get_conn(chal_no):
    resp = requests.post(f"{BASE_URL}/model/{chal_no}")
    return resp.json().get("conn_id")

# --- CHALLENGE 2: LIAR ---
# Logic: Sửa tên người gửi từ Alice thành Charlie
def solve_challenge_2():
    print("\n[*] Đang giải Challenge 2...")
    cid = get_conn(2)
    # Nhận tin từ Alice
    alice_msg = requests.post(f"{BASE_URL}/alice", json={"conn_id": cid, "content": ""}).json()["content"]
    # Sửa n:alice thành n:charlie
    modified_msg = alice_msg.replace("n:alice", "n:charlie")
    # Gửi cho Bob
    bob_reply = requests.post(f"{BASE_URL}/bob", json={"conn_id": cid, "content": modified_msg}).json()["content"]
    print(f"[+] Bob reply: {bob_reply}")

# --- CHALLENGE 3: MISSING ---
# Logic: Alice biến mất, mình tự tạo tin nhắn giả mạo gửi cho Bob
def solve_challenge_3():
    print("\n[*] Đang giải Challenge 3...")
    cid = get_conn(3)
    # Tự tạo nội dung mà Bob mong đợi
    fake_msg = "t:Hello|n:bob|t:this is|n:alice|t:give me the flag"
    bob_reply = requests.post(f"{BASE_URL}/bob", json={"conn_id": cid, "content": fake_msg}).json()["content"]
    print(f"[+] Bob reply: {bob_reply}")

if __name__ == "__main__":
    solve_challenge_2()
    solve_challenge_3()