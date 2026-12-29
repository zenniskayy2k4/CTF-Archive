import frida
import sys

def on_message(message, data):
    if message['type'] == 'send':
        payload = message['payload']
        if "FLAG:" in payload:
            print("\n" + "="*60)
            print(f"[+] THÀNH CÔNG! ĐÃ LẤY ĐƯỢC CỜ:\n====> {payload.split('FLAG:')[1]}")
            print("="*60 + "\n")
            frida.kill(pid) # Tắt game luôn cho gọn
            sys.exit(0)

print("[*] Đang mở game coinjam.exe...")
try:
    # Sửa lại đúng tên file của bạn
    pid = frida.spawn(["coinjam.exe"])
except Exception as e:
    print("[-] LỖI KHÔNG THỂ MỞ FILE:", e)
    print("[-] Đảm bảo bạn đang chạy script này cùng thư mục với file coinjam.exe!")
    sys.exit(1)

session = frida.attach(pid)

script_code = """
// Tự động lấy Base Address của file exe chính (bất chấp tên file là gì)
var baseAddr = Process.enumerateModules()[0].base;

var coinCounterAddr = baseAddr.add(0x1d01c);
var isGroundedAddr = baseAddr.add(0x1d010);
var flagStringAddr = baseAddr.add(0x1d040);

console.log("[+] Đã chèn mã thành công! Đang buff xu và bật Hack Bay...");

setInterval(function() {
    try {
        // 1. Ép số xu luôn là 10/10
        coinCounterAddr.writeU32(10);
        
        // 2. Ép trạng thái chạm đất = 1 (Cho phép bạn nhảy vô hạn lơ lửng trên không)
        isGroundedAddr.writeU8(1);

        // 3. Đọc trộm Flag khi game vừa giải mã xong
        var length = flagStringAddr.add(0x10).readU32();
        var capacity = flagStringAddr.add(0x18).readU32();

        if (length > 0 && length < 200) {
            var flagStr = "";
            if (capacity > 15) {
                var strPtr = flagStringAddr.readPointer();
                flagStr = strPtr.readUtf8String(length);
            } else {
                flagStr = flagStringAddr.readUtf8String(length);
            }

            // Gửi cờ về Python ngay khi thấy format CIT{
            if (flagStr.indexOf("CIT{") !== -1) {
                send("FLAG:" + flagStr);
            }
        }
    } catch (e) {}
}, 50);
"""

script = session.create_script(script_code)
script.on('message', on_message)
script.load()

# Cho phép game bắt đầu chạy
frida.resume(pid)

print("[*] GAME ĐÃ MỞ! Hãy chuyển sang cửa sổ đồ họa của game.")
print("[*] HƯỚNG DẪN:")
print("    1. Bạn sẽ thấy góc trái màn hình đã đổi thành Coins: 10/10.")
print("    2. Tôi đã bật 'Hack Bay' cho bạn. Hãy bấm phím NHẢY (Space/W/Mũi tên lên) LIÊN TỤC.")
print("    3. Bay thẳng nhân vật vào CÁNH CỬA ĐỎ (EXIT).")
print("[*] Chờ đợi cờ xuất hiện tại đây...")
sys.stdin.read()