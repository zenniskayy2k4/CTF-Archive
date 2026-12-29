setImmediate(function() {
    console.log("[*] Script đang chạy...");

    var mainModule = Process.enumerateModules()[0];
    var baseAddr = mainModule.base;
    
    console.log("[+] Module name: " + mainModule.name);
    console.log("[+] Base Address: " + baseAddr);

    var cipher1_addr = baseAddr.add(0x11b5);
    var cipher2_addr = baseAddr.add(0x11ed);

    // Tự viết hàm chuyển sang Hex và thêm số 0 cho chắc ăn
    function toHex(byteValue) {
        var hexStr = byteValue.toString(16);
        if (hexStr.length === 1) {
            hexStr = "0" + hexStr;
        }
        return "0x" + hexStr;
    }

    console.log("\n[*] --- DUMP MẢNG 1 (56 BYTES) TẠI 0x11b5 ---");
    try {
        var hex1 = [];
        for (var i = 0; i < 56; i++) {
            var b = Memory.readU8(cipher1_addr.add(i));
            hex1.push(toHex(b));
        }
        console.log("[" + hex1.join(', ') + "]");
    } catch(e) {
        console.log("[-] Lỗi khi đọc mảng 1: " + e);
    }

    console.log("\n[*] --- DUMP MẢNG 2 (27 BYTES) TẠI 0x11ed ---");
    try {
        var hex2 = [];
        for (var i = 0; i < 27; i++) {
            var b = Memory.readU8(cipher2_addr.add(i));
            hex2.push(toHex(b));
        }
        console.log("[" + hex2.join(', ') + "]");
    } catch(e) {
        console.log("[-] Lỗi khi đọc mảng 2: " + e);
    }
});