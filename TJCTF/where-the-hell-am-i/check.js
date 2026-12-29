const myGuesses = [
    {lat: 36.1124026, lng: -115.1728337}, // Round 1: Paris Las Vegas
    {lat: 43.4243966, lng: -73.7445278}, // Round 2: Prospect Mountain
    {lat: 0, lng: 0}, // Round 3
    {lat: 0, lng: 0}, // Round 4
    {lat: 0, lng: 0}, // Round 5
    {lat: 0, lng: 0}, // Round 6
    {lat: 0, lng: 0}, // Round 7
    {lat: 0, lng: 0}, // Round 8
    {lat: 0, lng: 0}  // Round 9
];

async function autoSolve() {
    while (true) {
        // Lấy state hiện tại
        let stateRes = await fetch("/api/state");
        let state = await stateRes.json();
        
        if (state.status === "complete") {
            console.log("%c🎉 Challenge complete! Flag: " + state.flag, "color: green; font-size: 20px");
            // Hiển thị flag lên giao diện
            document.getElementById('completionModal').classList.remove('hidden');
            document.getElementById('flagValue').textContent = state.flag;
            break;
        }
        
        if (state.status !== "in_progress") {
            console.log("Challenge is not in progress.");
            break;
        }
        
        // Đợi nếu bị dính rate limit
        if (state.cooldown_remaining > 0) {
            console.log(`⏳ Rate limit active. Waiting ${state.cooldown_remaining} seconds...`);
            await new Promise(r => setTimeout(r, 1000 * state.cooldown_remaining));
            continue;
        }

        let roundIndex = state.round_number - 1;
        let guess = myGuesses[roundIndex];
        
        // Nếu chưa điền toạ độ thì báo lỗi và dừng chạy
        if (!guess || (guess.lat === 0 && guess.lng === 0)) {
            console.log(`⚠️ Chưa điền toạ độ cho Round ${state.round_number}. Hãy cập nhật vào mảng myGuesses và gọi lại hàm autoSolve()!`);
            break;
        }
        
        console.log(`📍 Submitting Round ${state.round_number}: ${guess.lat}, ${guess.lng}`);
        
        // Gửi toạ độ dự đoán
        let guessRes = await fetch("/api/guess", {
            method: "POST",
            headers: { 
                "Content-Type": "application/json",
                "Accept": "application/json"
            },
            body: JSON.stringify({
                lat: guess.lat,
                lng: guess.lng,
                round_token: state.round_token
            })
        });
        
        let result = await guessRes.json();
        
        if (!result.ok) {
            console.error("❌ Đoán sai hoặc bị lỗi: ", result.message || "Wrong");
            let cooldown = result.retry_after_seconds || result.next_cooldown_seconds || 15;
            console.log(`Đợi ${cooldown}s để có thể đoán lại...`);
            break; // Dừng auto để bạn điều chỉnh lại toạ độ
        } else {
            console.log("%c✅ Chính xác! Chuyển sang round tiếp theo...", "color: #bada55");
            await new Promise(r => setTimeout(r, 1500)); // Nghỉ 1.5s chờ server tạo round mới an toàn
        }
    }
}

// Khởi chạy script
autoSolve();