import requests
import string

url = "https://aes-challenge-thingy.vercel.app/api/oracle"
block_size = 16

def get_oracle(text):
    payload = {"input": text}
    try:
        response = requests.post(url, json=payload)
        if response.status_code == 200:
            return response.json().get('ciphertext')
        return None
    except:
        return None

def solve():
    flag = ""
    # Thử tìm tối đa 64 ký tự (4 blocks)
    for i in range(64):
        # Tạo padding để đẩy ký tự tiếp theo của flag vào cuối block hiện tại
        padding_len = block_size - 1 - (len(flag) % block_size)
        padding = "A" * padding_len
        
        # Lấy ciphertext mục tiêu từ server
        target_cipher = get_oracle(padding)
        if not target_cipher:
            break
            
        # Xác định vị trí block chúng ta đang brute-force (0, 32, 64...)
        target_block_start = (len(flag) // block_size) * 32
        target_block_end = target_block_start + 32
        target_block = target_cipher[target_block_start:target_block_end]
        
        found = False
        # Thử mọi ký tự có thể có trong flag
        for char in string.printable:
            # Payload thử nghiệm: padding + các ký tự flag đã biết + ký tự đoán
            test_input = padding + flag + char
            test_cipher = get_oracle(test_input)
            
            if test_cipher:
                test_block = test_cipher[target_block_start:target_block_end]
                if test_block == target_block:
                    flag += char
                    print(f"Flag: {flag}")
                    found = True
                    break
        
        if not found:
            print("Đã tìm hết flag hoặc có lỗi xảy ra.")
            break
            
    print(f"\nKết quả cuối cùng: {flag}")

if __name__ == "__main__":
    solve()