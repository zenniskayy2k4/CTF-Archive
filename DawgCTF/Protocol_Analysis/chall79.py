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
        print(f"    [-] Lỗi {endpoint}: {res}")
        return None
    return res["content"]

# --- CHALLENGE 7: Mediation Attack ---
def solve_challenge_7():
    print("\n" + "="*40)
    print("[*] Đang giải Challenge 7...")
    try:
        cid = get_conn(7)
        alice_msg1 = req("alice", {"conn_id": cid, "content": ""}).get("content")
        nA_hex = alice_msg1.split("|")[3].split(":")[1]
        
        bob_msg1 = req("bob", {"conn_id": cid, "content": alice_msg1}).get("content")
        nB_hex = bob_msg1.split("|")[3].split(":")[1]
        
        keys_raw = util("gen_asym_key_pair", "", cid)
        pubE = keys_raw.split("|")[1].split(":")[1]
        privE = keys_raw.split("|")[3].split(":")[1]
        certE = util("get_cert", f"k:{pubE}|n:eve", cid)
        
        # Bob gửi cho Alice nhưng Alice từ chối, ta làm giả chữ ký của eve
        sigE = util("asym_sign", f"k:{privE}|t:n:eve|d:{nB_hex}|d:{nA_hex}", cid)
        
        alice_payload2 = f"k:{pubE}|n:eve|{certE}|d:{nB_hex}|{sigE}"
        alice_msg2 = req("alice", {"conn_id": cid, "content": alice_payload2}).get("content")
        
        bob_msg2 = req("bob", {"conn_id": cid, "content": alice_msg2}).get("content")
        print(f"[+] Flag bài 7: {bob_msg2}")
    except Exception as e:
        print(f"[-] Lỗi bài 7: {e}")

# --- CHALLENGE 9: Double Decryption Oracle ---
def solve_challenge_9():
    print("\n" + "="*40)
    print("[*] Đang giải Challenge 9...")
    try:
        cid = get_conn(9)
        alice_msg1 = req("alice", {"conn_id": cid, "content": ""}).get("content")
        pubA = alice_msg1.split("|")[0].split(":")[1]
        
        keys_raw = util("gen_asym_key_pair", "", cid)
        pubE = keys_raw.split("|")[1].split(":")[1]
        privE = keys_raw.split("|")[3].split(":")[1]
        certE = util("get_cert", f"k:{pubE}|n:eve", cid)
        
        bob_msg1 = req("bob", {"conn_id": cid, "content": alice_msg1}).get("content")
        outer_bob = bob_msg1.split("|")[3].split(":")[1]
        
        # VÒNG 1: Lột lớp vỏ ngoài cùng
        fake_outer1 = util("asym_encrypt", f"k:{pubA}|t:d:{outer_bob}|n:eve", cid)
        alice_msg2 = req("alice", {"conn_id": cid, "content": f"k:{pubE}|n:eve|{certE}|{fake_outer1}|n:alice"}).get("content")
        
        resp_outer1 = alice_msg2.split("|")[3].split(":")[1]
        resp_inner1_full = util("asym_decrypt", f"k:{privE}|d:{resp_outer1}", cid)
        m_extracted_enc = resp_inner1_full.split("|")[0].split(":")[1]
        
        m_extracted_full = util("asym_decrypt", f"k:{privE}|d:{m_extracted_enc}", cid)
        flag_enc_pubA = m_extracted_full.split("|")[0].split(":")[1]
        
        # VÒNG 2: Lột nốt lớp vỏ lõi
        fake_outer2 = util("asym_encrypt", f"k:{pubA}|t:d:{flag_enc_pubA}|n:eve", cid)
        alice_msg3 = req("alice", {"conn_id": cid, "content": f"k:{pubE}|n:eve|{certE}|{fake_outer2}|n:alice"}).get("content")
        
        resp_outer2 = alice_msg3.split("|")[3].split(":")[1]
        resp_inner2_full = util("asym_decrypt", f"k:{privE}|d:{resp_outer2}", cid)
        m_extracted_enc2 = resp_inner2_full.split("|")[0].split(":")[1]
        
        flag_full = util("asym_decrypt", f"k:{privE}|d:{m_extracted_enc2}", cid)
        print(f"[+] Flag bài 9: {flag_full}")
    except Exception as e:
        print(f"[-] Lỗi bài 9: {e}")

if __name__ == "__main__":
    solve_challenge_7()
    solve_challenge_9()