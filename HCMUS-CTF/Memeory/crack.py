import pykeepass

print("Đang kiểm tra két sắt...")
password = "Aww_geez_i_sure_hope_nobody_find_this_super_secret_password"

try:
    # Thử mở không cần keyfile
    kp = pykeepass.PyKeePass("darkest_secrets.kdbx", password=password)
    print("[+] Két sắt đã mở thành công!")
except Exception as e:
    print(f"[-] LỖI: {type(e).__name__} - {e}")