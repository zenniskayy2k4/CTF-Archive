import plistlib
import os

# Đường dẫn đến thư mục Triage của bạn
base_path = r"E:\Cyber Security\CTF\ARA 7.0 CTF\wilson disaster\192_20260226_060806\192-Triage"

sys_version_path = os.path.join(base_path, "System", "Library", "CoreServices", "SystemVersion.plist")
prefs_path = os.path.join(base_path, "Library", "Preferences", "SystemConfiguration", "preferences.plist")

print("=== THÔNG TIN PHIÊN BẢN (VERSION) ===")
try:
    with open(sys_version_path, 'rb') as f:
        sys_plist = plistlib.load(f)
        print(f"[+] Product Name:    {sys_plist.get('ProductName')}")
        print(f"[+] Product Version: {sys_plist.get('ProductVersion')}  <-- (Dùng cái này)")
        print(f"[+] Build Version:   {sys_plist.get('ProductBuildVersion')}")
except Exception as e:
    print("[-] Lỗi đọc SystemVersion:", e)

print("\n=== THÔNG TIN TÊN MÁY (NAME) ===")
try:
    with open(prefs_path, 'rb') as f:
        prefs_plist = plistlib.load(f)
        system_dict = prefs_plist.get('System', {})
        sys_dict = system_dict.get('System', {})
        
        computer_name = sys_dict.get('ComputerName')
        print(f"[+] Computer Name:   {computer_name}  <-- (Dùng cái này)")
        
        # Để đối chiếu xem LocalHostName là gì
        network_dict = system_dict.get('Network', {})
        hostnames_dict = network_dict.get('HostNames', {})
        print(f"[+] LocalHostName:   {hostnames_dict.get('LocalHostName')}")
except Exception as e:
    print("[-] Lỗi đọc preferences:", e)