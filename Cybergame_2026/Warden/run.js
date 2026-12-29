// run.js
var cipher = [0x5f, 0x6e, 0x70, 0x6b, 0xe2, 0x19, 0x97, 0x61, 0x3c, 0x45, 0x79, 0x2e, 0x87, 0xf0, 0xa9, 0x87, 0x2b, 0xdc, 0xd2, 0x1f, 0x9b, 0x35, 0x1a, 0x97, 0x11, 0x7f, 0xdc, 0x54, 0xdc, 0xea, 0x72, 0x8f, 0x34, 0x98, 0x78, 0x4b, 0xac, 0xe6, 0x26, 0x80, 0x95, 0x5b, 0x84, 0x8b, 0x64, 0x11, 0x54, 0x04, 0x50, 0x70, 0xf9, 0x4d, 0xad, 0x35, 0x4e, 0x19];

console.log("[*] Đã gắn Frida thành công! Chờ bạn gõ phím bên tab kia...");

var baseAddr = Process.enumerateModules()[0].base;
var targetFunc = baseAddr.add(0x1490);

Interceptor.attach(targetFunc, {
    onEnter: function(args) {
        console.log("[+] Bắt được tín hiệu! Đang tráo Ciphertext...");
        this.inputPtr = args[4];
        this.outputPtr = args[6];
        this.len = cipher.length;

        // Ép vòng lặp chạy đúng 56 lần
        args[5] = ptr(this.len);

        // Ghi đè từng byte một (Cách này bất tử, không bao giờ lỗi)
        for (var i = 0; i < this.len; i++) {
            Memory.writeU8(this.inputPtr.add(i), cipher[i]);
        }
    },
    onLeave: function(retval) {
        console.log("\n[+] ĐÃ GIẢI MÃ XONG. DUMP KẾT QUẢ:\n");
        var result = Memory.readByteArray(this.outputPtr, this.len);
        console.log(hexdump(result, { offset: 0, length: this.len, header: false, ansi: true }));
        
        try {
            var flag = Memory.readUtf8String(this.outputPtr, this.len);
            console.log("\n========================================");
            console.log("🚩 FLAG: " + flag);
            console.log("========================================\n");
        } catch(e) {}
    }
});