// Hàm chuyển đổi số thập phân sang Gray Code 5-bit
function toGray(n) {
    let g = n ^ (n >> 1); 
    return g.toString(2).padStart(5, '0');
}

// Tự động click vào bánh xe với độ dịch (shift) là 4
for (let slice = 0; slice < 32; slice++) {
    // Dịch giá trị đi 4 vị trí (tương ứng khoảng cách từ A đến E)
    let shiftedValue = (slice + 4) % 32; 
    let bin = toGray(shiftedValue);
    
    for (let ring = 0; ring < 5; ring++) {
        if (bin[ring] === '1') {
            let path = document.querySelector(`.ring-slice[data-ring="${ring}"][data-slice="${slice}"]`);
            if (path) {
                path.dispatchEvent(new Event('click'));
            }
        }
    }
}