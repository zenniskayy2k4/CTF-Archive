from pwn import *
import ast
import time

r = None

def connect():
    global r
    while True:
        try:
            if r:
                try:
                    r.close()
                except:
                    pass
            r = remote('tjc.tf', 31002, timeout=5)
            r.recvuntil(b'Type quit to exit.')
            return
        except Exception:
            print("[-] Server quá tải, đang kết nối lại...")
            time.sleep(1)

def get_avg_gradient(hex_payload, min_samples=10):
    global r
    sums = [0] * 64
    counts = [0] * 64
    
    while min(counts) < min_samples:
        try:
            r.sendline(hex_payload.encode())
            resp = r.recvline().decode().strip()
            
            if 'tjctf{' in resp:
                print("\n[+] BINGO! SERVER TRẢ FLAG TRỰC TIẾP:", resp)
                exit(0)
                
            if "class" in resp:
                start = resp.find('[')
                end = resp.find(']') + 1
                if start != -1 and end != 0:
                    arr = ast.literal_eval(resp[start:end].replace('null', 'None'))
                    for i, val in enumerate(arr):
                        if val is not None:
                            sums[i] += val
                            counts[i] += 1
        except Exception:
            connect()
            
    return [sums[i] / counts[i] if counts[i] > 0 else 0 for i in range(64)]

def run():
    print("[*] KHỞI CHẠY TẤN CÔNG MODEL INVERSION BẰNG PGD...")
    connect()

    # Khởi tạo 64 biến liên tục ở mức 0.5 (ở giữa 0 và 1)
    x_float = [0.5] * 64
    
    # Learning Rate siêu nhỏ gọn để bước đi mượt mà, không bị vấp ranh giới
    learning_rate = 0.01 

    for step in range(500):
        # Bước 1: Rút trích input nhị phân dựa trên ngưỡng 0.5 của mảng liên tục
        x_discrete = [1 if val > 0.5 else 0 for val in x_float]
        
        binary_str = "".join(map(str, x_discrete))
        hex_payload = f"{int(binary_str, 2):016x}"
        
        # Bước 2: Query gradient từ server
        g = get_avg_gradient(hex_payload, min_samples=10)
        
        max_grad = max(abs(v) for v in g)
        print(f"\n[*] Bước {step} | Payload: {hex_payload} | Max Gradient: {max_grad:.2f}")
        
        # Bước 3: Cập nhật đồng thời 64 biến (Cập nhật liên tục)
        for i in range(64):
            # Trừ gradient để tìm Minimum Loss
            x_float[i] -= learning_rate * g[i]
            # Ép giá trị luôn nằm trong khoảng [0, 1]
            x_float[i] = max(0.0, min(1.0, x_float[i]))
            
        # Thử dịch thử sang ASCII xem ra chữ không
        try:
            current_bytes = int(hex_payload, 16).to_bytes(8, byteorder='big')
            print(f"[>] Thử giải mã ASCII: {current_bytes.decode(errors='ignore')}")
        except:
            pass
            
        # Nếu Gradient đã triệt tiêu về gần 0, nghĩa là ta đã chạm đúng đáy!
        if max_grad < 2.0:
            print("\n" + "="*50)
            print("[+] ĐÃ HỘI TỤ TẠI GLOBAL MINIMUM! MÔ HÌNH BỊ INVERT HOÀN TOÀN.")
            print(f"🚩 PAYLOAD TỐI ƯU CỦA BẠN LÀ: {hex_payload}")
            print(f"👉 Hãy submit Flag: tjctf{{{hex_payload}}}")
            # Đề phòng trường hợp text là flag, hãy nhìn dòng ASCII in ra nữa nhé.
            print("="*50)
            break

if __name__ == '__main__':
    run()