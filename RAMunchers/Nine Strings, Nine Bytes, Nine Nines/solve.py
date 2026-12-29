def decode_base999(encoded_str):
    # Tách độ dài (length) và dữ liệu (data)
    length_str, data = encoded_str.split(':')
    length = int(length_str)
    
    # Chia dữ liệu thành các khối 3 ký tự
    chunks = [data[i:i+3] for i in range(0, len(data), 3)]
    
    # Khôi phục lại Big Integer từ cơ số 999
    n = 0
    for chunk in chunks:
        n = n * 999 + int(chunk)
        
    # Chuyển số nguyên lớn ngược lại thành bytes và decode ra text
    try:
        decoded_bytes = n.to_bytes(length, byteorder='big')
        return decoded_bytes.decode('utf-8')
    except Exception as e:
        return f"Error: {e}"

def main():
    try:
        with open("output.txt", "r") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if line:
                    result = decode_base999(line)
                    print(f"--- Line {idx + 1} ---")
                    print(result, end="\n\n")
    except FileNotFoundError:
        print("File output.txt not found.")

if __name__ == "__main__":
    main()