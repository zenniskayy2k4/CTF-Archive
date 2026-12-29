import requests

BASE_URL = "https://protocols.live"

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
        return None
    return res["content"]

# --- CHALLENGE 6: Lowe's Attack ---
def solve_challenge_6():
    print("\n" + "="*40)
    print("[*] Đang giải Challenge 6...")
    try:
        cid = get_conn(6)
        bob_msg1 = req("bob", {"conn_id": cid, "content": ""}).get("content")
        pubB = bob_msg1.split("|")[0].split(":")[1]
        
        keys_raw = util("gen_asym_key_pair", "", cid)
        pubE = keys_raw.split("|")[1].split(":")[1]
        privE = keys_raw.split("|")[3].split(":")[1]
        certE = util("get_cert", f"k:{pubE}|n:eve", cid)
        
        req("alice", {"conn_id": cid, "content": ""}) # Xả trạng thái đầu
        
        alice_msg1 = req("alice", {"conn_id": cid, "content": f"k:{pubE}|n:eve|{certE}"}).get("content")
        enc_msg1 = alice_msg1.split(":")[1]
        
        dec_alice1 = util("asym_decrypt", f"k:{privE}|d:{enc_msg1}", cid)
        nA_hex = dec_alice1.split("|")[0].split(":")[1]
        
        enc_for_bob = util("asym_encrypt", f"k:{pubB}|t:{dec_alice1}", cid)
        bob_msg2 = req("bob", {"conn_id": cid, "content": enc_for_bob}).get("content")
        
        enc_nA_nB = bob_msg2.split(":")[1]
        alice_msg2 = req("alice", {"conn_id": cid, "content": f"d:{enc_nA_nB}"}).get("content")
        
        enc_nB = alice_msg2.split(":")[1]
        dec_nB = util("asym_decrypt", f"k:{privE}|d:{enc_nB}", cid)
        nB_hex = dec_nB.split(":")[1]
        
        enc_nB_bob = util("asym_encrypt", f"k:{pubB}|t:d:{nB_hex}", cid)
        bob_msg3 = req("bob", {"conn_id": cid, "content": enc_nB_bob}).get("content")
        
        hash_key = util("hash_data", f"d:{nA_hex}{nB_hex}", cid)
        hash_key_hex = hash_key.split(":")[1]
        
        cipher = bob_msg3.split(":")[1]
        
        # MẸO: Thử lần lượt các Nonce được suy ra từ quá trình bắt tay
        nonces_to_try = [
            nA_hex[:24],         # 24 ký tự đầu của nA
            nB_hex[:24],         # 24 ký tự đầu của nB
            hash_key_hex[:24],   # 24 ký tự đầu của Hash Key
            hash_key_hex[-24:],  # 24 ký tự cuối của Hash Key
            "00" * 12            # Nonce rỗng
        ]
        
        for n in nonces_to_try:
            flag = util("sym_decrypt", f"k:{hash_key_hex}|d:{n}|d:{cipher}", cid)
            if flag:
                print(f"[+] Flag bài 6: {flag}")
                break
                
    except Exception as e:
        print(f"[-] Lỗi bài 6: {e}")

# --- CHALLENGE 8: Reflection Attack ---
def solve_challenge_8():
    print("\n" + "="*40)
    print("[*] Đang giải Challenge 8...")
    try:
        cid = get_conn(8)
        
        # 1. Lấy thông tin định danh của cả Bob và Alice
        bob_msg1 = req("bob", {"conn_id": cid, "content": ""}).get("content")
        alice_msg1 = req("alice", {"conn_id": cid, "content": ""}).get("content")
        
        # 2. Đóng vai Alice, gửi định danh của Alice cho Bob để mở phiên
        nA_fake = "11" * 32
        bob_msg2 = req("bob", {"conn_id": cid, "content": f"{alice_msg1}|d:{nA_fake}"}).get("content")
        
        # 3. Bob sập bẫy, trả về mã thách thức nB
        nB_full = bob_msg2.split("|")[0]
        
        # 4. TẤN CÔNG PHẢN XẠ: Cầm nB VÀ định danh của Bob ném sang cho Alice!
        # Alice tưởng Bob yêu cầu kết nối, cô ấy sẽ tạo ra chữ ký hoàn hảo dành cho Bob
        alice_msg2 = req("alice", {"conn_id": cid, "content": f"{bob_msg1}|{nB_full}"}).get("content")
        
        # 5. Gửi chữ ký mượn được từ Alice lại cho Bob -> Lấy Cờ!
        bob_msg3 = req("bob", {"conn_id": cid, "content": alice_msg2}).get("content")
        
        print(f"[+] Flag bài 8: {bob_msg3}")
    except Exception as e:
        print(f"[-] Lỗi bài 8: {e}")

if __name__ == "__main__":
    solve_challenge_6()
    solve_challenge_8()