import subprocess
import random
import time

ALPHABET = "BCDFGHJKLMNPQRST"
TARGET_SCORE = 2026

def get_score(profile):
    try:
        result = subprocess.run(["./faultline", "score", profile], capture_output=True, text=True)
        output = result.stdout.strip()
        if "invalid" in output or not output:
            return None
        return int(output.split()[0])
    except:
        return None

def generate_random_profile():
    return "".join(random.choice(ALPHABET) for _ in range(12))

def solve():
    print(f"--- Đang tìm kiếm profile đạt điểm {TARGET_SCORE} ---")
    
    # Khởi tạo ngẫu nhiên
    current_profile = list(generate_random_profile())
    current_score = get_score("".join(current_profile))
    
    best_ever_score = current_score
    stuck_counter = 0

    while True:
        if current_score == TARGET_SCORE:
            final_p = "".join(current_profile)
            print(f"\n\n[!!!] THÀNH CÔNG: {final_p}")
            return final_p

        # Chọn một vị trí ngẫu nhiên để thử thay đổi
        idx = random.randint(0, 11)
        original_char = current_profile[idx]
        
        # Thử tất cả ký tự trong alphabet cho vị trí đó
        found_better = False
        possible_moves = []

        for char in ALPHABET:
            if char == original_char: continue
            current_profile[idx] = char
            temp_p = "".join(current_profile)
            score = get_score(temp_p)
            
            if score is not None:
                diff = abs(TARGET_SCORE - score)
                possible_moves.append((diff, char, score))

        if possible_moves:
            # Sắp xếp các lựa chọn theo độ gần với TARGET_SCORE
            possible_moves.sort()
            best_diff, best_char, best_score = possible_moves[0]

            # Nếu tìm thấy bước đi tốt hơn hoặc bằng điểm cũ (để giữ cho nó di chuyển)
            if best_diff < abs(TARGET_SCORE - current_score) or (best_diff == abs(TARGET_SCORE - current_score) and random.random() < 0.3):
                current_profile[idx] = best_char
                current_score = best_score
                stuck_counter = 0
            else:
                current_profile[idx] = original_char # Trả lại như cũ
                stuck_counter += 1
        
        # Nếu bị kẹt quá lâu (ví dụ 50 lần thử không cải thiện)
        if stuck_counter > 50:
            print(f"\n[!] Bị kẹt tại {current_score}, đang thực hiện đột biến...")
            # Đột biến: Thay đổi ngẫu nhiên 3 vị trí
            for _ in range(3):
                current_profile[random.randint(0, 11)] = random.choice(ALPHABET)
            current_score = get_score("".join(current_profile))
            stuck_counter = 0

        # In tiến độ liên tục trên một dòng
        print(f"\rScore: {current_score:5} | Best: {best_ever_score:5} | Profile: {''.join(current_profile)}", end="")
        
        if abs(TARGET_SCORE - current_score) < abs(TARGET_SCORE - best_ever_score):
            best_ever_score = current_score

if __name__ == "__main__":
    p = solve()
    print("\n--- BƯỚC CUỐI ---")
    print(f"Lệnh 1: ./faultline token {p}")
    print(f"Lệnh 2: ./faultline submit {p} <TOKEN_NHẬN_ĐƯỢC>")