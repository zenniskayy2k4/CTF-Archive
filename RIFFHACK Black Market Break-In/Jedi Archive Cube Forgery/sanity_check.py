"""
SANITY CHECK QUAN TRỌNG: token THẬT (callsign="guest", chữ ký do chính
server tạo ra ở /issue) phải PASS được /dock. Nếu nó cũng bị từ chối
"signature invalid", nghĩa là có vấn đề ở cách ta GỬI token lên /dock
(không phải vấn đề về crypto/forge) -- ví dụ sai tên field, sai format,
token bị thay đổi khi truyền qua lại, v.v.

Script này:
1. Lấy token MỚI TINH ngay lập tức từ /issue.
2. Gửi NGUYÊN VẸN (không sửa 1 ký tự) token đó lên /dock.
3. In rõ ràng pass/fail.
4. Nếu fail, thử các cách gửi khác nhau (json vs form vs raw) để tìm
   đúng cách /dock mong đợi.
5. Gửi thêm 1 signature ngẫu nhiên (sai chắc chắn) để so sánh thông
   điệp lỗi -- nếu khác với lỗi ở bước 2, đó là manh mối quan trọng.
"""

import requests
import json
import os

URL = "http://162.243.101.55:5000"


def get_fresh_token(callsign="guest"):
    r = requests.post(f"{URL}/issue", json={"callsign": callsign}, timeout=10)
    return r.json()["token"]


def main():
    print("=" * 70)
    print("BƯỚC 1: Lấy token thật mới tinh từ /issue")
    print("=" * 70)
    token = get_fresh_token("guest")
    print(f"Token: {token}")
    print()

    print("=" * 70)
    print("BƯỚC 2: Gửi NGUYÊN VẸN token thật lên /dock (cách chuẩn: JSON, key='token')")
    print("=" * 70)
    r = requests.post(f"{URL}/dock", json={"token": token}, timeout=10)
    print(f"[HTTP {r.status_code}] {r.text}")
    print()

    if r.status_code == 200:
        print("[+] OK! Token thật pass bình thường. Vấn đề KHÔNG nằm ở cách gửi request.")
        print("    (Điều này có nghĩa là kết luận trước đó về forge thất bại là đáng tin.)")
    else:
        print("[!] BẤT THƯỜNG: token THẬT (chữ ký do chính server ký) mà cũng bị từ chối!")
        print("    => Khả năng cao có vấn đề ở CÁCH GỬI request, KHÔNG PHẢI ở crypto.")
        print("    Đang thử các cách gửi khác để tìm định dạng đúng...")
        print()

        # Thử các biến thể request khác nhau
        variants = []

        # Variant: gửi qua form data thay vì JSON
        variants.append(("form-urlencoded", lambda: requests.post(
            f"{URL}/dock", data={"token": token}, timeout=10)))

        # Variant: gửi qua query string
        variants.append(("query string", lambda: requests.post(
            f"{URL}/dock", params={"token": token}, timeout=10)))

        # Variant: header Content-Type khác
        variants.append(("raw JSON string body", lambda: requests.post(
            f"{URL}/dock",
            data=json.dumps({"token": token}),
            headers={"Content-Type": "application/json"},
            timeout=10)))

        # Variant: tách message/signature thành 2 field riêng
        msg_part, sig_part = token.split(".", 1)
        variants.append(("message+signature riêng biệt", lambda: requests.post(
            f"{URL}/dock", json={"message": msg_part, "signature": sig_part}, timeout=10)))

        for name, fn in variants:
            try:
                rv = fn()
                print(f"  [{name}] [HTTP {rv.status_code}] {rv.text[:200]}")
            except Exception as ex:
                print(f"  [{name}] LỖI: {ex}")
        print()

    print("=" * 70)
    print("BƯỚC 3: So sánh với chữ ký HOÀN TOÀN RANDOM (kỳ vọng: cũng bị từ chối,")
    print("         nhưng xem message lỗi có khác BƯỚC 2 không -- nếu khác, đó là oracle)")
    print("=" * 70)
    msg_part = token.split(".", 1)[0]
    import base64
    random_sig = base64.urlsafe_b64encode(os.urandom(128)).decode().rstrip("=")
    random_token = f"{msg_part}.{random_sig}"

    r2 = requests.post(f"{URL}/dock", json={"token": random_token}, timeout=10)
    print(f"[HTTP {r2.status_code}] {r2.text}")
    print()

    print("=" * 70)
    print("BƯỚC 4: Thử token bị cắt ngắn / sai định dạng để xem lỗi khác nhau thế nào")
    print("=" * 70)
    malformed_cases = [
        ("token rỗng", ""),
        ("không có dấu chấm", "abcdefgh"),
        ("hai dấu chấm", f"{msg_part}.{random_sig}.extra"),
        ("chỉ có message, signature rỗng", f"{msg_part}."),
        ("message hỏng (sai base64)", f"!!!notbase64!!!.{random_sig}"),
    ]
    for name, bad_token in malformed_cases:
        try:
            rb = requests.post(f"{URL}/dock", json={"token": bad_token}, timeout=10)
            print(f"  [{name}] [HTTP {rb.status_code}] {rb.text[:200]}")
        except Exception as ex:
            print(f"  [{name}] LỖI: {ex}")


if __name__ == "__main__":
    main()
