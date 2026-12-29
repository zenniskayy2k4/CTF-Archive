console.log("[*] Frida script đang khởi chạy...");

// Thay vì tìm theo tên, lấy trực tiếp module chính (vượt qua lỗi sai tên file)
var mainModule = Process.mainModule;
var baseAddr = mainModule.base;

console.log("[+] Base Address tìm thấy tại: " + baseAddr);
console.log("[+] Tên module: " + mainModule.name);

// Các offset chuẩn từ bản IDA của bạn
var offsetMemcmp = 0x29DB; 
var offsetCase4Call = 0x2783;

// 1. Hook Memcmp để xem Flag sau khi bị biến đổi
var targetMemcmp = baseAddr.add(offsetMemcmp);
Interceptor.attach(targetMemcmp, {
    onEnter: function (args) {
        var size = args[2].toInt32();
        if (size === 32) { // Chỉ quan tâm đến bước kiểm tra 32 byte cuối
            console.log("\n" + "=".repeat(20));
            console.log("[!] PHÁT HIỆN BƯỚC KIỂM TRA FLAG CUỐI CÙNG");
            console.log("[+] Dữ liệu hiện tại (sau VM): \n" + hexdump(args[0], { length: 32 }));
            console.log("[+] Dữ liệu mục tiêu (unk_4214): \n" + hexdump(args[1], { length: 32 }));
            console.log("=".repeat(20));
        }
    }
});

// 2. Hook Case 4 để xem các hàm động đang làm gì
var targetCase4 = baseAddr.add(offsetCase4Call);
Interceptor.attach(targetCase4, {
    onEnter: function (args) {
        console.log("[*] Đang thực thi hàm động tại: " + this.context.rax);
        // Nếu muốn xem code động tại đó, bỏ comment dòng dưới:
        console.log(hexdump(this.context.rax, { length: 32 }));
    }
});