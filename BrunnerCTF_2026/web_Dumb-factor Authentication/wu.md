Flag:

```text
brunner{ch1ef_duck_0ff1c3r_4ppr0v3d_th1s_fl4g}
```

Chuỗi exploit:

1. `/robots.txt` tiết lộ route `/feedback/view?id=`.
2. Brute-force PIN 6 chữ số; không có rate limit. PIN hợp lệ thay đổi theo chu kỳ TOTP.
3. Đăng nhập user thường.
4. Vào `/settings`, gửi:

```http
action=update_username
username=admin
```

Do không kiểm tra username trùng, tài khoản thường trở thành `admin`.
5. Reset TOTP, lấy secret trong QR `otpauth://`, tính PIN mới rồi đăng nhập lại.
6. Truy cập:

```text
/feedback/view?id=24
```

Ticket `24` chứa audit flag.