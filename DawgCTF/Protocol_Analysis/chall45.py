import requests

BASE_URL = "https://protocols.live"

def get_conn(chal_no):
    resp = requests.post(f"{BASE_URL}/model/{chal_no}")
    return resp.json().get("conn_id")

def call_util(endpoint, content, cid):
    payload = {"conn_id": cid, "content": content}
    resp = requests.post(f"{BASE_URL}/util/{endpoint}", json=payload)
    res_json = resp.json()
    if "content" not in res_json:
        print(f"[-] Lỗi API {endpoint}: {res_json}")
        return None
    return res_json["content"]

def req(endpoint, payload):
    resp = requests.post(f"{BASE_URL}/{endpoint}", json=payload)
    try:
        return resp.json()
    except Exception:
        return {}

def get_conn(chal_no):
    return req(f"model/{chal_no}", {}).get("conn_id")

def util(endpoint, content, cid):
    res = req(f"util/{endpoint}", {"conn_id": cid, "content": content})
    if "content" not in res:
        print(f"    [-] Lỗi {endpoint}: {res}")
        return None
    return res["content"]

# --- CHALLENGE 4 ---
def solve_challenge_4():
    print("\n[*] Đang giải Challenge 4...")
    cid = get_conn(4)
    alice_msg = req("alice", {"conn_id": cid, "content": ""}).get("content")
    
    parts = alice_msg.split("|")
    key = parts[-2].split(":")[1]
    nonce = parts[-1].split(":")[1]
    
    bob_reply = req("bob", {"conn_id": cid, "content": alice_msg}).get("content")
    encrypted_flag = bob_reply.split("|")[-1].split(":")[1]
    
    flag = util("sym_decrypt", f"k:{key}|d:{nonce}|d:{encrypted_flag}", cid)
    print(f"[+] Flag bài 4: {flag}")

# --- CHALLENGE 5: MITM ---
def solve_challenge_5():
    print("\n" + "="*40)
    print("[*] Đang giải Challenge 5...")
    cid = get_conn(5)
    
    # 1. Tạo khóa (lấy CẢ Public và Private)
    keys_raw = util("gen_asym_key_pair", "", cid)
    pubX = keys_raw.split("|")[1].split(":")[1]
    privX = keys_raw.split("|")[3].split(":")[1] # Fix lỗi: Dùng privX để giải mã!
    
    # 2. Lấy tin Alice, tráo khóa
    alice_msg = req("alice", {"conn_id": cid, "content": ""}).get("content")
    parts = alice_msg.split("|")
    parts[-1] = f"k:{pubX}"
    
    # 3. Gửi cho Bob
    bob_resp = req("bob", {"conn_id": cid, "content": "|".join(parts)}).get("content")
    encrypted_flag = bob_resp.split("|")[-1].split(":")[1]
    
    # 4. Giải mã bằng privX
    flag = util("asym_decrypt", f"k:{privX}|d:{encrypted_flag}", cid)
    print(f"[+] Flag bài 5: {flag}")

if __name__ == "__main__":
    solve_challenge_4()
    solve_challenge_5()