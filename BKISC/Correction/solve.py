# Từ điển Morse tùy chỉnh bao gồm chữ, số và các ký tự đặc biệt trong bài
MORSE_DICT = {
    '.-': 'a', '-...': 'b', '-.-.': 'c', '-..': 'd', '.': 'e',
    '..-.': 'f', '--.': 'g', '....': 'h', '..': 'i', '.---': 'j',
    '-.-': 'k', '.-..': 'l', '--': 'm', '-.': 'n', '---': 'o',
    '.--.': 'p', '--.-': 'q', '.-.': 'r', '...': 's', '-': 't',
    '..-': 'u', '...-': 'v', '.--': 'w', '-..-': 'x', '-.--': 'y',
    '--..': 'z', '.----': '1', '..---': '2', '...--': '3',
    '....-': '4', '.....': '5', '-....': '6', '--...': '7',
    '---..': '8', '----.': '9', '-----': '0', 
    '..--.-': '_', '-.-.--': '!', '---.-.': '{', '---..-': '}'
}

# Chuỗi mật mã gốc
cipher = "^💢😭😭😭 ^💢😭💢 ^😭😭 ^😭😭😭 ^💢😭💢😭 💢💢💢😭💢😭 😭💢💢😭 😭😭😭😭 😭😭😭😭💢 😭😭 😭😭💢💢😭💢 💢😭💢😭 😭😭😭😭 😭💢💢💢💢 💢😭 😭😭😭😭 😭😭💢💢😭💢 💢😭😭 💢💢💢💢💢 💢😭 💢😭💢😭💢💢 💢😭💢😭💢💢 💢😭💢😭💢💢 💢💢💢😭😭💢"

def solve_ctf(cipher_text):
    flag = ""
    
    # Cắt chuỗi thành từng cụm dựa vào khoảng trắng
    blocks = cipher_text.split()
    
    for block in blocks:
        is_upper = False
        
        # Kiểm tra nếu có dấu ^ thì là ký tự viết hoa
        if block.startswith('^'):
            is_upper = True
            block = block[1:] # Loại bỏ dấu ^ để xử lý phần emoji
            
        # Thay thế emoji bằng ký hiệu Morse chuẩn
        morse_char = block.replace('💢', '-').replace('😭', '.')
        
        # Tra cứu từ điển và ráp vào flag
        if morse_char in MORSE_DICT:
            decoded_char = MORSE_DICT[morse_char]
            # Áp dụng quy tắc hoa/thường
            flag += decoded_char.upper() if is_upper else decoded_char
        else:
            print(f"[!] Cảnh báo: Không tìm thấy ký tự Morse cho '{morse_char}'")
            
    return flag

# Chạy chương trình
if __name__ == "__main__":
    flag = solve_ctf(cipher)
    print(f"Flag: {flag}")