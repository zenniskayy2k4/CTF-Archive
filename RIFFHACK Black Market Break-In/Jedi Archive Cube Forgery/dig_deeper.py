"""
PHÁT HIỆN: token THẬT (chữ ký do server tự ký ở /issue, đã verify khớp
100% theo PKCS#1 v1.5 chuẩn bằng tính toán độc lập) vẫn bị /dock từ
chối với "signature invalid". Đây là bug trong logic verify của /dock,
không phải vấn đề toán học.

Script này dò các khả năng phổ biến gây ra loại bug này:

1. /dock có thể decode base64url SAI cách (vd dùng base64 chuẩn thay vì
   urlsafe, hoặc thiếu xử lý padding '=').
2. /dock có thể tính hash trên chuỗi SAI (vd hash lại msg_b64 thay vì
   msg đã decode, hoặc ngược lại) -- thử gửi token với message đã
   encode theo nhiều kiểu khác nhau.
3. /dock có thể yêu cầu thêm field nào đó ngoài "token" (vd "callsign"
   riêng để đối chiếu).
4. /dock có thể có vấn đề timing/cache khiến token vừa issue chưa kịp
   "active" -- thử delay trước khi gọi /dock.
5. /dock có thể yêu cầu Content-Type khác, hoặc có CSRF/session cần
   duy trì giữa /issue và /dock (cookies).
"""

import requests
import json
import base64
import time

URL = "http://162.243.101.55:5000"


def get_fresh_token_with_session(session, callsign="guest"):
    r = session.post(f"{URL}/issue", json={"callsign": callsign}, timeout=10)
    print(f"  /issue -> [HTTP {r.status_code}] cookies: {dict(session.cookies)}")
    return r.json()["token"]


def main():
    print("=" * 70)
    print("TEST 1: Dùng cùng 1 session (cookies) cho /issue và /dock")
    print("=" * 70)
    s = requests.Session()
    token = get_fresh_token_with_session(s, "guest")
    r = s.post(f"{URL}/dock", json={"token": token}, timeout=10)
    print(f"  /dock (cùng session) -> [HTTP {r.status_code}] {r.text}")
    print()

    print("=" * 70)
    print("TEST 2: Delay trước khi gọi /dock (phòng trường hợp có cache/async)")
    print("=" * 70)
    token2 = get_fresh_token_with_session(requests, "guest") if False else None
    r_issue = requests.post(f"{URL}/issue", json={"callsign": "guest"}, timeout=10)
    token2 = r_issue.json()["token"]
    time.sleep(2)
    r2 = requests.post(f"{URL}/dock", json={"token": token2}, timeout=10)
    print(f"  /dock (sau delay 2s) -> [HTTP {r2.status_code}] {r2.text}")
    print()

    print("=" * 70)
    print("TEST 3: Gửi token với Content-Type / header biến thể")
    print("=" * 70)
    r_issue = requests.post(f"{URL}/issue", json={"callsign": "guest"}, timeout=10)
    token3 = r_issue.json()["token"]

    headers_variants = [
        ("Accept: application/json thêm vào", {"Accept": "application/json", "Content-Type": "application/json"}),
        ("User-Agent giả lập browser", {"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"}),
        ("X-Requested-With", {"Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest"}),
    ]
    for name, headers in headers_variants:
        r = requests.post(f"{URL}/dock", json={"token": token3}, headers=headers, timeout=10)
        print(f"  [{name}] -> [HTTP {r.status_code}] {r.text[:150]}")
    print()

    print("=" * 70)
    print("TEST 4: So sánh độ dài / encoding của token y hệt giữa /issue response")
    print("         và những gì ta gửi đi (kiểm tra có bị strip/truncate gì không)")
    print("=" * 70)
    r_issue = requests.post(f"{URL}/issue", json={"callsign": "guest"}, timeout=10)
    raw_response_text = r_issue.text
    token4 = r_issue.json()["token"]
    print(f"  Raw response text length: {len(raw_response_text)}")
    print(f"  Token length (sau json parse): {len(token4)}")
    print(f"  Token có khoảng trắng đầu/cuối không: {token4 != token4.strip()}")
    print(f"  Token repr (50 ký tự đầu): {token4[:50]!r}")
    print(f"  Token repr (50 ký tự cuối): {token4[-50:]!r}")

    # Gửi lại với strip() để loại trừ khả năng có whitespace ẩn
    token4_stripped = token4.strip()
    r4 = requests.post(f"{URL}/dock", json={"token": token4_stripped}, timeout=10)
    print(f"  /dock (token.strip()) -> [HTTP {r4.status_code}] {r4.text}")
    print()

    print("=" * 70)
    print("TEST 5: Thử lấy token bằng callsign có ký tự đặc biệt / unicode")
    print("         (phòng trường hợp /issue và /dock encode JSON khác nhau,")
    print("         vd ensure_ascii=True vs False, hoặc separators khác)")
    print("=" * 70)
    for cs in ["guest", "tëst", "test space", "test\ttab"]:
        try:
            r_issue = requests.post(f"{URL}/issue", json={"callsign": cs}, timeout=10)
            tok = r_issue.json().get("token")
            if not tok:
                print(f"  [callsign={cs!r}] issue failed: {r_issue.text}")
                continue
            r_dock = requests.post(f"{URL}/dock", json={"token": tok}, timeout=10)
            print(f"  [callsign={cs!r}] /dock -> [HTTP {r_dock.status_code}] {r_dock.text[:150]}")
        except Exception as ex:
            print(f"  [callsign={cs!r}] LỖI: {ex}")
    print()

    print("=" * 70)
    print("TEST 6: Kiểm tra /dock có endpoint GET, hoặc method khác không")
    print("=" * 70)
    r_issue = requests.post(f"{URL}/issue", json={"callsign": "guest"}, timeout=10)
    token6 = r_issue.json()["token"]
    try:
        r_get = requests.get(f"{URL}/dock", params={"token": token6}, timeout=10)
        print(f"  GET /dock?token=... -> [HTTP {r_get.status_code}] {r_get.text[:150]}")
    except Exception as ex:
        print(f"  GET /dock LỖI: {ex}")
    print()

    print("=" * 70)
    print("TEST 7: In toàn bộ response headers của /dock (có thể có hint trong header)")
    print("=" * 70)
    r_issue = requests.post(f"{URL}/issue", json={"callsign": "guest"}, timeout=10)
    token7 = r_issue.json()["token"]
    r7 = requests.post(f"{URL}/dock", json={"token": token7}, timeout=10)
    print(f"  Status: {r7.status_code}")
    print(f"  Headers:")
    for k, v in r7.headers.items():
        print(f"    {k}: {v}")
    print(f"  Body: {r7.text}")


if __name__ == "__main__":
    main()
