"""
Jedi Archive Cube Forgery - solver (debug-first version)

Cách dùng:
    pip install requests gmpy2 --break-system-packages
    python solve.py

Script này chia làm 3 GIAI ĐOẠN RÕ RÀNG. Mỗi giai đoạn IN RA TOÀN BỘ
dữ liệu thô nhận được, để bạn (hoặc Claude ở lượt sau) có thể đọc và
biết chính xác server trả về cái gì -- thay vì đoán mò cấu trúc payload.

GIAI ĐOẠN 1: Lấy public key thô, in nguyên JSON.
GIAI ĐOẠN 2: Lấy 1 token mẫu, tách message/signature, decode base64url,
             in ra message gốc (raw bytes + thử parse JSON), in độ dài
             chữ ký theo byte để bạn biết key_length_bytes có khớp
             với n.bit_length() không (nếu sai, có thể message dùng
             padding khác, hoặc encode khác base64url).
GIAI ĐOẠN 3: Vét cạn forge bằng cube-root attack (Bleichenbacher e=3),
             nhưng CHỈ chạy nếu e == 3 (nếu e khác 3, in cảnh báo và
             dừng, vì kỹ thuật này không áp dụng được).

QUAN TRỌNG: script KHÔNG tự đoán field 'clearance', 'dock', v.v.
Nó lấy message gốc, chỉ đổi field bạn chỉ định qua FIELDS_TO_CHANGE,
giữ nguyên các field khác y hệt bản gốc -- để không vô tình đổi cấu
trúc JSON mà server có thể đang strict-check.
"""

import requests
import hashlib
import json
import base64
import sys
import math

try:
    import gmpy2
except ImportError:
    print("[-] Thiếu thư viện gmpy2. Cài bằng:")
    print("    pip install gmpy2 --break-system-packages")
    sys.exit(1)

URL = "http://162.243.101.55:5000"

ASN1_PREFIXES = {
    "SHA-256": (hashlib.sha256, bytes.fromhex("3031300d060960864801650304020105000420")),
    "SHA-1":   (hashlib.sha1,   bytes.fromhex("3021300906052b0e03021a05000414")),
    "MD5":     (hashlib.md5,    bytes.fromhex("3020300c06082a864886f70d0205050004 10".replace(" ", ""))),
}


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def try_int(v):
    """Server có thể trả n/e dạng số, dạng string thập phân, hoặc hex (0x...)."""
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s)


def stage1_get_pubkey():
    print("=" * 70)
    print("GIAI ĐOẠN 1: GET /pubkey")
    print("=" * 70)
    r = requests.get(f"{URL}/pubkey", timeout=10)
    print(f"[HTTP {r.status_code}] Raw response text:")
    print(r.text)
    print()

    data = r.json()
    n = try_int(data["n"])
    e = try_int(data["e"])
    key_len = (n.bit_length() + 7) // 8

    print(f"[+] n = {n}")
    print(f"[+] n.bit_length() = {n.bit_length()} bits -> key_len = {key_len} bytes")
    print(f"[+] e = {e}")
    print()

    if e != 3:
        print(f"[!] CẢNH BÁO: e = {e}, KHÔNG phải 3.")
        print("    Cube-root forgery (Bleichenbacher) chỉ áp dụng trực tiếp khi e=3.")
        print("    Nếu e=65537, kỹ thuật này không dùng được theo cách thông thường;")
        print("    cần xem lại đề bài / tìm hướng tấn công khác.")
        print()

    return n, e, key_len


def stage2_get_sample_token():
    print("=" * 70)
    print("GIAI ĐOẠN 2: POST /issue (lấy token mẫu)")
    print("=" * 70)
    r = requests.post(f"{URL}/issue", json={"callsign": "guest"}, timeout=10)
    print(f"[HTTP {r.status_code}] Raw response text:")
    print(r.text)
    print()

    data = r.json()
    # Thử vài key phổ biến server có thể dùng để trả token
    token = data.get("token") or data.get("jwt") or data.get("pass")
    if token is None:
        print("[-] Không tìm thấy field 'token' trong response. Toàn bộ JSON:")
        print(json.dumps(data, indent=2, ensure_ascii=False))
        sys.exit(1)

    print(f"[+] Token thô: {token}")

    if "." not in token:
        print("[-] Token không chứa dấu '.' -> không phải dạng message.signature như kỳ vọng.")
        sys.exit(1)

    msg_b64, sig_b64 = token.split(".", 1)

    print(f"[+] Phần message (base64url): {msg_b64}")
    print(f"[+] Phần signature (base64url): {sig_b64}")
    print()

    # Decode message
    try:
        msg_raw = b64url_decode(msg_b64)
        print(f"[+] Message sau khi base64url-decode (raw bytes, {len(msg_raw)} bytes):")
        print(f"    {msg_raw!r}")
    except Exception as ex:
        print(f"[-] Lỗi decode message base64url: {ex}")
        msg_raw = None

    msg_json = None
    if msg_raw is not None:
        try:
            msg_json = json.loads(msg_raw.decode("utf-8"))
            print(f"[+] Message parse được thành JSON:")
            print(f"    {json.dumps(msg_json, indent=2, ensure_ascii=False)}")
        except Exception as ex:
            print(f"[*] Message KHÔNG phải JSON thuần (hoặc lỗi parse: {ex}).")
            print(f"    -> Có thể server dùng định dạng khác (vd: 'callsign:guest:exp:123').")

    # Decode signature
    try:
        sig_raw = b64url_decode(sig_b64)
        sig_int = int.from_bytes(sig_raw, "big")
        print(f"\n[+] Signature sau khi base64url-decode: {len(sig_raw)} bytes")
        print(f"    Dạng số nguyên: {sig_int}")
    except Exception as ex:
        print(f"[-] Lỗi decode signature base64url: {ex}")
        sig_raw = None
        sig_int = None

    print()
    return token, msg_b64, sig_b64, msg_raw, msg_json, sig_raw, sig_int


def verify_against_pubkey(n, e, sig_int, msg_b64, msg_raw):
    """
    Thử tự verify chữ ký mẫu = sig_int^e mod n, rồi in ra kết quả thô.
    Việc này giúp ta REVERSE ENGINEER chính xác server build "payload cần ký"
    như thế nào (hash của cái gì, có padding gì) thay vì đoán.
    """
    print("=" * 70)
    print("GIAI ĐOẠN 2.5: Tự verify chữ ký mẫu để soi cấu trúc padding thật")
    print("=" * 70)
    if sig_int is None:
        print("[-] Không có signature hợp lệ để verify.")
        return None

    key_len = (n.bit_length() + 7) // 8
    decrypted = pow(sig_int, e, n)
    decrypted_bytes = decrypted.to_bytes(key_len, "big")

    print(f"[+] sig^e mod n (hex, {key_len} bytes):")
    print(f"    {decrypted_bytes.hex()}")
    print(f"[+] sig^e mod n (raw bytes, có thể có ký tự không in được):")
    print(f"    {decrypted_bytes!r}")
    print()

    # So khớp với các giả thuyết hash phổ biến
    candidates = {
        "hash(msg_b64url_string)": msg_b64.encode(),
        "hash(raw_decoded_json_bytes)": msg_raw if msg_raw else b"",
    }

    print("[*] Đối chiếu phần ĐUÔI của sig^e mod n với hash(...) của các ứng viên payload:")
    for label, payload in candidates.items():
        if not payload:
            continue
        for h_name, h_val in [
            ("SHA-256", hashlib.sha256(payload).digest()),
            ("SHA-1", hashlib.sha1(payload).digest()),
            ("MD5", hashlib.md5(payload).digest()),
        ]:
            match = decrypted_bytes.endswith(h_val)
            marker = "  <<<< KHỚP!" if match else ""
            print(f"    [{label} | {h_name}] {h_val.hex()}{marker}")
    print()
    print("[*] Nếu có dòng KHỚP ở trên, đó chính là (payload, hash_algo) thật server dùng.")
    print("    Đối chiếu phần ĐẦU của sig^e mod n (00 01 ff...) để biết kiểu padding.")
    print()

    return decrypted_bytes


def find_forgery_root(prefix: bytes, key_len: int):
    """
    prefix: các byte cố định ở ĐẦU bản tin sau khi mã hoá ngược (00 01 ff...00 ASN1 HASH),
    phần còn lại (đuôi) được coi là 'garbage' tự do.
    Trả về s sao cho s^3, viết dưới dạng key_len bytes, có phần ĐẦU == prefix.
    """
    garbage_len = key_len - len(prefix)
    if garbage_len < 0:
        return None
    target = int.from_bytes(prefix + b"\x00" * garbage_len, "big")
    s, exact = gmpy2.iroot(target, 3)
    s = int(s)
    if not exact:
        s += 1
    check = pow(s, 3).to_bytes(key_len, "big")
    if check.startswith(prefix):
        return s
    return None


def stage3_forge(n, e, key_len, base_msg_json, fields_to_change):
    """
    PHÂN TÍCH (đã verify bằng tính toán offline, xem chi tiết trong hội thoại):

    Token mẫu thật dùng PKCS#1 v1.5 + SHA-256. Nhưng ASN.1+SHA256 dài 51
    bytes = 39.8% của key 1024-bit (128 byte) -- VƯỢT ngưỡng ~33% cần thiết
    để cube-root (Bleichenbacher) forge hoạt động, BẤT KỂ garbage đặt ở
    đầu/giữa/cuối. Đã thử cả hai và xác nhận 0 nghiệm với SHA-256.

    Tuy nhiên, đây chính là lỗ hổng Bleichenbacher GỐC (2006): nếu verifier
    đọc OID trong ASN.1 DigestInfo để biết dùng thuật toán hash nào (đúng
    chuẩn PKCS#1), ta có thể tự chọn MD5 hoặc SHA-1 thay vì SHA-256:
      - MD5:   ASN1+HASH = 34 bytes = 26.6% của key -> CÓ nghiệm (đã verify)
      - SHA-1: ASN1+HASH = 35 bytes = 27.3% của key -> CÓ nghiệm (đã verify)
    Cả hai đều dưới ngưỡng 33%, nên cube-root forge khả thi về toán học.
    Đây là điều CẦN THỬ THỰC TẾ vì ta không biết server có đọc OID đúng
    chuẩn (dễ bị forge) hay hardcode SHA-256 only (sẽ không bị forge được
    theo cách này).
    """
    print("=" * 70)
    print("GIAI ĐOẠN 3: Forge bằng cube-root, thử MD5/SHA-1 (giảm độ dài ASN1+HASH)")
    print("=" * 70)

    if e != 3:
        print(f"[-] Bỏ qua: e = {e}, không phải 3.")
        return
    if base_msg_json is None:
        print("[-] Không có message gốc dạng JSON để sửa.")
        return

    payload = dict(base_msg_json)
    payload.update(fields_to_change)
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode()
    msg_b64 = b64url_encode(payload_bytes)

    print(f"[+] Payload forge: {payload_bytes!r}")
    print()

    forged_token = None

    # Chỉ thử MD5 và SHA-1 -- SHA-256 đã chứng minh vô vọng (39.8% > 33%)
    for h_name in ["MD5", "SHA-1"]:
        h_func, asn1 = ASN1_PREFIXES[h_name]
        h_val = h_func(payload_bytes).digest()
        asn1_hash = asn1 + h_val
        pct = len(asn1_hash) * 8 / (key_len * 8) * 100

        print(f"[*] Thử {h_name}: ASN1+HASH = {len(asn1_hash)} bytes ({pct:.1f}% của key)")

        max_ff = key_len - 3 - len(asn1_hash)
        any_root_found = False

        for ff_len in range(1, max_ff + 1):
            prefix = b"\x00\x01" + b"\xff" * ff_len + b"\x00" + asn1_hash
            s = find_forgery_root(prefix, key_len)
            if s is None:
                continue
            any_root_found = True

            sig_bytes = s.to_bytes(key_len, "big")
            sig_b64 = b64url_encode(sig_bytes)
            token = f"{msg_b64}.{sig_b64}"

            r = requests.post(f"{URL}/dock", json={"token": token}, timeout=10)
            print(f"    [ff_len={ff_len:3d}] -> [HTTP {r.status_code}] {r.text}")

            if r.status_code == 200:
                print(f"\n🎉 THÀNH CÔNG với {h_name}! Token được chấp nhận.")
                print(f"Response: {r.text}")
                print(f"\nToken forge:\n{token}")
                forged_token = token
                break

            try:
                reason = str(r.json().get("reason", "")).lower()
            except Exception:
                reason = r.text.lower()
            if "signature" not in reason and "invalid" not in reason:
                print(f"\n[!] CHỮ KÝ ({h_name}) ĐÃ ĐƯỢC SERVER CHẤP NHẬN!")
                print(f"    Bị từ chối vì lý do khác: {r.text}")
                print(f"    -> Thử đổi field khác trong fields_to_change")
                print(f"\nToken forge (đã pass verify):\n{token}")
                forged_token = token
                break

        if forged_token:
            break
        if not any_root_found:
            print(f"    [-] Không tìm được ff_len nào có nghiệm (bất thường, kiểm tra lại tính toán).")
        print()

    print()
    if forged_token is None:
        print("[-] Cả MD5 và SHA-1 đều không thành công trên server thật.")
        print("    => Server CÓ THỂ:")
        print("      1. Hardcode chỉ chấp nhận SHA-256 (không đọc OID để chọn hash)")
        print("         -> miễn nhiễm với kiểu downgrade-hash Bleichenbacher gốc.")
        print("      2. Dùng thư viện verify chuẩn (vd: pycryptodome pkcs1_15.verify,")
        print("         cryptography.hazmat) -- các thư viện này verify ĐÚNG CHUẨN,")
        print("         kiểm tra suffix EXACT (không cho garbage ở giữa hay cuối).")
        print("    => Nếu vậy, cube-root/Bleichenbacher KHÔNG phải hướng đúng cho bài này.")
        print("    Hướng khác nên thử:")
        print("      - Tìm endpoint/file ẩn (robots.txt, /admin, /debug, /.env, /source)")
        print("      - Xem kỹ các trường 'clearance'/'manifest'/'role'/'sector' có giá trị")
        print("        nào khác ngoài 'transit'/'civilian'/'pilot'/'outer-rim' không")
        print("        (có thể chỉ cần ký lại với giá trị khác bằng CHÍNH thuật toán")
        print("        SHA-256 chuẩn -- nhưng việc đó cần private key, trừ khi có lỗi")
        print("        logic nào đó ở /dock cho phép ký hộ, vd timing leak hoặc oracle).")
        print("      - Đọc kỹ tên bài 'Cube Forgery' và thử các giá trị field khác nhau")
        print("        để xem /issue có cho phép tự đặt 'clearance':'master' ngay từ đầu")
        print("        (tức lỗ hổng nằm ở /issue thiếu validate, không phải ở chữ ký).")


OLD_N = 133665768242826190346112582853959896287568921815598933000408865799373038941069007404560222319152597957384808743738591952607770507813240181613309371732555500669488510389867600351357003489463751164600941464250621866407986560912626833999683686067355438771121914575068694765845140853946968462353181265684197649607


def check_shared_prime_with_old_n(n):
    """
    Nhiều CTF instance-per-team sinh n bằng cách random p, q mỗi lần spawn,
    nhưng đôi khi implementation có bug (vd dùng seed cố định, hoặc pool
    prime nhỏ) khiến hai n khác nhau VẪN CHIA SẺ một thừa số nguyên tố
    chung. Nếu đúng vậy, gcd(n_cu, n_moi) != 1 sẽ LỘ NGAY thừa số đó,
    và ta có private key tức thì -- không cần Bleichenbacher gì cả.
    Đây là bước RẺ (1 phép gcd) nên luôn đáng thử trước.
    """
    print("=" * 70)
    print("KIỂM TRA: n mới có chia sẻ thừa số nguyên tố với n cũ không?")
    print("=" * 70)
    g = math.gcd(n, OLD_N)
    print(f"[*] gcd(n_moi, n_cu) = {g}")
    if g != 1 and g != n and g != OLD_N:
        print(f"[!!!] PHÁT HIỆN THỪA SỐ CHUNG! p = {g}")
        q = n // g
        print(f"      q = n_moi // p = {q}")
        print(f"      Kiểm tra p*q == n_moi: {g*q == n}")
        return g
    else:
        print("[-] Không chia sẻ thừa số chung với n cũ. (Đây là kết quả mong đợi")
        print("    nếu server sinh khóa RSA đúng cách, ngẫu nhiên thật mỗi lần.)")
        print()
    return None


def fermat_factor(n, max_iter=500000):
    """Hiệu quả nếu p, q gần nhau (|p-q| nhỏ)."""
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for i in range(max_iter):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def check_weak_n(n):
    print("=" * 70)
    print("KIỂM TRA: n có yếu không? (chia hết cho e, Fermat factorization)")
    print("=" * 70)
    print(f"[*] n % 3 = {n % 3}  (nếu = 0, n chia hết cho e -> vấn đề khác hẳn)")
    print(f"[*] Thử Fermat factorization (500k vòng, chỉ hiệu quả nếu p,q gần nhau)...")
    res = fermat_factor(n, 500000)
    print(f"[*] Kết quả Fermat: {res}")
    print()
    return res


def main():
    n, e, key_len = stage1_get_pubkey()

    # Kiểm tra rẻ trước khi làm gì khác: n có yếu / có chung thừa số với n cũ không?
    shared_p = check_shared_prime_with_old_n(n)
    if shared_p:
        print("[!!!] Dùng thừa số chung để tính private key và ký trực tiếp.")
        print("      (Cần code bổ sung: tính d, rồi ký bằng pow(m, d, n))")
        return
    fermat_res = check_weak_n(n)
    if fermat_res:
        print("[!!!] n bị factor được bằng Fermat! Dùng p, q để tính private key.")
        return

    token, msg_b64, sig_b64, msg_raw, msg_json, sig_raw, sig_int = stage2_get_sample_token()
    verify_against_pubkey(n, e, sig_int, msg_b64, msg_raw)

    # ==== CHỈNH Ở ĐÂY ====
    # Sau khi xem output GIAI ĐOẠN 2 (cấu trúc msg_json thật), sửa lại
    # các field cần nâng quyền cho khớp với field thật server dùng.
    # Mặc định dưới đây chỉ đổi 'callsign' -> 'admin', vì đó là field
    # CHẮC CHẮN tồn tại (server yêu cầu nó trong POST /issue).
    fields_to_change = {
        "callsign": "admin",
    }

    stage3_forge(n, e, key_len, msg_json, fields_to_change)


if __name__ == "__main__":
    main()