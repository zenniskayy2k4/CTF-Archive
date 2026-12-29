import time
import random
from z3 import Solver, Int, And, Or, sat
import datetime
import pytz

# --- Thông tin từ output.txt và bài toán ---
value_list_str = "[123790633, 156591608, 147000916, 125772724, 131152757, 152644709, 144001980, 112930002, 118794552, 150363810, 132253260, 129427768, 125337368, 132414473, 139338226, 121261563, 134915261, 133063748, 129569576, 135580576, 141567869, 142129037, 150793830, 139504515, 143094641, 143348690, 133597992]"
value_list = eval(value_list_str) # eval an toàn vì input là từ chính bạn

FLAG_FORMAT_STR = "0160ca14{????????????????????????????????????}"
FLAG_LEN = len(FLAG_FORMAT_STR) # 46
NUM_EQUATIONS = 27 # 27 giá trị trong value_list
COEFF_MAX_VAL = 2**16

# --- Xác định các ký tự đã biết và chưa biết của FLAG ---
known_char_indices = {}
for i in range(9): # "0160ca14{"
    known_char_indices[i] = ord(FLAG_FORMAT_STR[i])
known_char_indices[FLAG_LEN - 1] = ord("}") # Ký tự cuối là '}'

unknown_indices = [i for i in range(FLAG_LEN) if i not in known_char_indices]
# unknown_indices sẽ là [9, 10, ..., 44]

# --- Xác định khoảng seed ---
seed_lower_bound = 0
seed_upper_bound = 0
try:
    timezone = pytz.utc 
    publish_time_str = "15/05/2025 - 11:27 AM" # Thời điểm đăng bài
    dt_publish = datetime.datetime.strptime(publish_time_str, '%d/%m/%Y - %I:%M %p')
    dt_publish_aware = timezone.localize(dt_publish)
    
    # "khởi tạo và kiểm thử vài phút trước khi đăng" -> ví dụ 10 phút trước
    dt_earliest_aware = dt_publish_aware - datetime.timedelta(minutes=10) 

    seed_upper_bound = int(dt_publish_aware.timestamp())
    seed_lower_bound = int(dt_earliest_aware.timestamp())

    print(f"Dự kiến thời gian đăng bài (UTC): {dt_publish_aware}")
    print(f"Dự kiến thời gian sớm nhất server tạo seed (UTC): {dt_earliest_aware}")
    print(f"Khoảng seed (Unix timestamp) sẽ thử: [{seed_lower_bound}, {seed_upper_bound}]")
    print(f"Tổng số seed sẽ thử: {seed_upper_bound - seed_lower_bound + 1}\n")

except ValueError as e:
    print(f"Lỗi khi parse thời gian: {e}")
    print("Không thể tự động xác định khoảng seed. Hãy đặt thủ công seed_lower_bound và seed_upper_bound.")
    exit()
except Exception as e:
    print(f"Lỗi không xác định khi xử lý thời gian: {e}")
    exit()

if seed_lower_bound == 0 or seed_upper_bound == 0:
    print("Không thể xác định khoảng seed. Thoát.")
    exit()
    
# --- Hàm tái tạo coefficients_list ---
def reconstruct_coefficients(seed_val, num_equations, flag_len, coeff_max):
    local_random = random.Random() # Tạo instance riêng để không ảnh hưởng global random
    local_random.seed(seed_val)
    
    coeffs_list = []
    for _ in range(num_equations):
        coeffs_for_one_eq = []
        for _ in range(flag_len):
            coeffs_for_one_eq.append(local_random.randint(1, coeff_max))
        coeffs_list.append(coeffs_for_one_eq)
    return coeffs_list

# --- Vòng lặp brute-force seed và giải bằng Z3 ---
found_flag = None
for current_seed in range(seed_lower_bound, seed_upper_bound + 1):
    if (current_seed - seed_lower_bound) % 60 == 0 : # In progress mỗi phút (giả sử 1 seed/giây)
         print(f"Đang thử seed: {current_seed} ({time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(current_seed))})")

    reconstructed_coeffs_list = reconstruct_coefficients(current_seed, NUM_EQUATIONS, FLAG_LEN, COEFF_MAX_VAL)
    
    solver = Solver()
    
    # Tạo biến Z3 cho các ký tự chưa biết
    unknown_vars_z3 = [Int(f'flag_char_idx_{original_idx}') for original_idx in unknown_indices]
    
    # Thêm ràng buộc cho các ký tự chưa biết (ví dụ: printable ASCII, hoặc cụ thể hơn)
    # Dựa vào "0160ca14{...}" -> phần thân có thể là hex (a-f, 0-9) và '_'
    for var_z3 in unknown_vars_z3:
        is_digit = And(var_z3 >= ord('0'), var_z3 <= ord('9'))
        is_lower_hex = And(var_z3 >= ord('a'), var_z3 <= ord('f'))
        is_underscore = (var_z3 == ord('_'))
        # Nếu cần mở rộng:
        # is_upper_hex = And(var_z3 >= ord('A'), var_z3 <= ord('F'))
        # is_alpha_lower = And(var_z3 >= ord('g'), var_z3 <= ord('z')) # các chữ thường khác
        # is_alpha_upper = And(var_z3 >= ord('A'), var_z3 <= ord('Z')) # chữ hoa
        solver.add(Or(is_digit, is_lower_hex, is_underscore))

    # Xây dựng và thêm 27 phương trình
    for i in range(NUM_EQUATIONS):
        equation_sum_z3 = 0
        current_equation_coeffs = reconstructed_coeffs_list[i]
        
        for j in range(FLAG_LEN): # j là index của ký tự trong FLAG (0 đến 45)
            coeff_val = current_equation_coeffs[j]
            if j in known_char_indices:
                equation_sum_z3 += coeff_val * known_char_indices[j]
            else: # Ký tự chưa biết
                # Tìm index tương ứng trong unknown_vars_z3
                # unknown_indices[k] == j
                k = unknown_indices.index(j)
                equation_sum_z3 += coeff_val * unknown_vars_z3[k]
        
        solver.add(equation_sum_z3 == value_list[i])
        
    # Kiểm tra nghiệm
    if solver.check() == sat:
        model = solver.model()
        
        result_flag_chars = [''] * FLAG_LEN
        # Điền các ký tự đã biết
        for idx, char_code in known_char_indices.items():
            result_flag_chars[idx] = chr(char_code)
        
        # Điền các ký tự giải được từ Z3
        all_unknown_chars_valid = True
        for k_unknown_idx, original_flag_idx in enumerate(unknown_indices):
            # original_flag_idx là index thực sự trong FLAG (ví dụ 9, 10, ...)
            # k_unknown_idx là index trong list unknown_vars_z3 (0, 1, ...)
            var_z3_to_eval = unknown_vars_z3[k_unknown_idx] # Biến Z3 tương ứng
            
            char_code = model.eval(var_z3_to_eval).as_long()
            
            # Kiểm tra lại ràng buộc ký tự (Z3 đôi khi có thể trả về giá trị ngoài ý muốn nếu ràng buộc lỏng)
            char_val = chr(char_code)
            if not (('0' <= char_val <= '9') or \
                    ('a' <= char_val <= 'f') or \
                    (char_val == '_')):
                # print(f"Seed {current_seed}: Ký tự không hợp lệ '{char_val}' (code {char_code}) tại vị trí {original_flag_idx}. Bỏ qua seed này.")
                all_unknown_chars_valid = False
                break # Dừng kiểm tra ký tự cho seed này

            result_flag_chars[original_flag_idx] = char_val
        
        if not all_unknown_chars_valid:
            continue # Chuyển sang seed tiếp theo

        final_flag_candidate = "".join(result_flag_chars)
        
        # Kiểm tra lại định dạng đầy đủ
        if final_flag_candidate.startswith("0160ca14{") and \
           final_flag_candidate.endswith("}") and \
           len(final_flag_candidate) == FLAG_LEN:
            
            print(f"\n[+] FLAG TIỀM NĂNG được tìm thấy với seed {current_seed} ({time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(current_seed))})")
            print(f"    FLAG: {final_flag_candidate}")
            found_flag = final_flag_candidate
            break # Dừng khi tìm thấy flag hợp lệ đầu tiên
    # else:
        # print(f"Seed {current_seed} không cho nghiệm (unsat hoặc unknown).")

if found_flag:
    print("\nHoàn thành! FLAG tìm được:", found_flag)
else:
    print("\nKhông tìm thấy FLAG nào trong khoảng seed đã thử.")