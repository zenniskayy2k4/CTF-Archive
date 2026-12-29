import time
import random
from z3 import Solver, Int, And, Or, sat
import datetime
import pytz # Cần cài đặt: pip install pytz
import multiprocessing

# --- Thông tin từ output.txt và bài toán ---
# value_list được lấy từ file output.txt
value_list_str = [123790633, 156591608, 147000916, 125772724, 131152757, 152644709, 144001980, 112930002, 118794552, 150363810, 132253260, 129427768, 125337368, 132414473, 139338226, 121261563, 134915261, 133063748, 129569576, 135580576, 141567869, 142129037, 150793830, 139504515, 143094641, 143348690, 133597992]
value_list = eval(value_list_str)

FLAG_FORMAT_STR = "0160ca14{????????????????????????????????????}"
FLAG_LEN = len(FLAG_FORMAT_STR) # 46
NUM_EQUATIONS = len(value_list) # Nên là 27
COEFF_MAX_VAL = 2**16

# --- Xác định các ký tự đã biết và chưa biết của FLAG ---
known_char_indices = {}
for i in range(9): # "0160ca14{"
    known_char_indices[i] = ord(FLAG_FORMAT_STR[i])
known_char_indices[FLAG_LEN - 1] = ord("}") # Ký tự cuối là '}'

unknown_indices = [i for i in range(FLAG_LEN) if i not in known_char_indices]

# --- Hàm tái tạo coefficients_list ---
def reconstruct_coefficients(seed_val, num_equations, flag_len, coeff_max):
    local_random = random.Random()
    local_random.seed(seed_val)
    
    coeffs_list = []
    for _ in range(num_equations):
        coeffs_for_one_eq = []
        for _ in range(flag_len):
            coeffs_for_one_eq.append(local_random.randint(1, coeff_max))
        coeffs_list.append(coeffs_for_one_eq)
    return coeffs_list

# --- Hàm giải cho một khoảng seed (sẽ chạy trong mỗi process) ---
def solve_for_seed_range(seed_start, seed_end, result_queue, process_id):
    print(f"[Process-{process_id}] Bắt đầu thử seed từ {seed_start} đến {seed_end}")
    for current_seed in range(seed_start, seed_end + 1):
        # Cập nhật tiến độ thưa hơn để tránh quá nhiều output
        if (current_seed - seed_start) % 50 == 0 and current_seed != seed_start:
            print(f"[Process-{process_id}] Đang thử seed: {current_seed} ({time.strftime('%H:%M:%S', time.localtime(current_seed))})")

        reconstructed_coeffs_list = reconstruct_coefficients(current_seed, NUM_EQUATIONS, FLAG_LEN, COEFF_MAX_VAL)
        
        solver = Solver()
        unknown_vars_z3 = [Int(f'flag_char_idx_{original_idx}') for original_idx in unknown_indices]
        
        for var_z3 in unknown_vars_z3:
            is_digit = And(var_z3 >= ord('0'), var_z3 <= ord('9'))
            is_lower_hex = And(var_z3 >= ord('a'), var_z3 <= ord('f'))
            is_underscore = (var_z3 == ord('_'))
            solver.add(Or(is_digit, is_lower_hex, is_underscore))

        for i in range(NUM_EQUATIONS):
            equation_sum_z3 = 0
            current_equation_coeffs = reconstructed_coeffs_list[i]
            for j in range(FLAG_LEN):
                coeff_val = current_equation_coeffs[j]
                if j in known_char_indices:
                    equation_sum_z3 += coeff_val * known_char_indices[j]
                else:
                    k = unknown_indices.index(j)
                    equation_sum_z3 += coeff_val * unknown_vars_z3[k]
            solver.add(equation_sum_z3 == value_list[i])
            
        if solver.check() == sat:
            model = solver.model()
            result_flag_chars = [''] * FLAG_LEN
            for idx, char_code in known_char_indices.items():
                result_flag_chars[idx] = chr(char_code)
            
            all_unknown_chars_valid = True
            for k_unknown_idx, original_flag_idx in enumerate(unknown_indices):
                var_z3_to_eval = unknown_vars_z3[k_unknown_idx]
                char_code = model.eval(var_z3_to_eval).as_long()
                char_val = chr(char_code)
                if not (('0' <= char_val <= '9') or \
                        ('a' <= char_val <= 'f') or \
                        (char_val == '_')):
                    all_unknown_chars_valid = False
                    break
                result_flag_chars[original_flag_idx] = char_val
            
            if all_unknown_chars_valid:
                final_flag_candidate = "".join(result_flag_chars)
                if final_flag_candidate.startswith("0160ca14{") and \
                   final_flag_candidate.endswith("}") and \
                   len(final_flag_candidate) == FLAG_LEN:
                    
                    print(f"\n[Process-{process_id}] !!! FLAG TIỀM NĂNG được tìm thấy với seed {current_seed} ({time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(current_seed))})")
                    print(f"    FLAG: {final_flag_candidate}")
                    result_queue.put(final_flag_candidate)
                    return # Dừng process này
        
        # Kiểm tra xem có yêu cầu dừng từ process cha không (để dừng sớm nếu flag đã được tìm thấy bởi process khác)
        if not result_queue.empty(): # Không phải cách lý tưởng nhất để check, nhưng đơn giản
            try:
                # Nếu có gì đó trong queue, có thể là flag đã được tìm thấy (hoặc None từ process khác)
                # Một cách tốt hơn là dùng một Event hoặc Pipe riêng để báo dừng
                # Tạm thời, nếu queue không rỗng, cứ giả định là nên check và có thể dừng
                if result_queue.full(): # Không hẳn, nhưng nếu có item thì process khác có thể đã xong
                     pass # Không làm gì phức tạp ở đây để tránh deadlock
            except Exception:
                 pass


    result_queue.put(None) # Báo hiệu process này đã hoàn thành và không tìm thấy gì
    print(f"[Process-{process_id}] Hoàn thành khoảng seed [{seed_start}, {seed_end}], không tìm thấy FLAG.")

# --- Main execution block ---
if __name__ == "__main__":
    multiprocessing.freeze_support() # Cần cho Windows khi đóng gói thành exe

    # --- Xác định khoảng seed ---
    seed_lower_bound = 0
    seed_upper_bound = 0
    try:
        timezone = pytz.utc 
        publish_time_str = "15/05/2025 - 11:27 AM"
        # Khoảng thời gian "vài phút trước" - thử 10 phút
        # Bạn có thể điều chỉnh timedelta(minutes=...) này
        time_delta_minutes = 10 
        dt_publish = datetime.datetime.strptime(publish_time_str, '%d/%m/%Y - %I:%M %p')
        dt_publish_aware = timezone.localize(dt_publish)
        dt_earliest_aware = dt_publish_aware - datetime.timedelta(minutes=time_delta_minutes) 

        seed_upper_bound = int(dt_publish_aware.timestamp())
        seed_lower_bound = int(dt_earliest_aware.timestamp())

        print(f"Thông tin thời gian:")
        print(f"  Thời gian đăng bài ước tính (UTC): {dt_publish_aware}")
        print(f"  Thời gian sớm nhất tạo seed (UTC): {dt_earliest_aware}")
        print(f"  Khoảng seed (Unix timestamp) sẽ thử: [{seed_lower_bound}, {seed_upper_bound}]")
        total_seeds_to_try = seed_upper_bound - seed_lower_bound + 1
        print(f"  Tổng số seed sẽ thử: {total_seeds_to_try}\n")

    except Exception as e:
        print(f"Lỗi khi xử lý thời gian: {e}")
        print("Không thể tự động xác định khoảng seed. Hãy đặt thủ công seed_lower_bound và seed_upper_bound.")
        exit()

    if total_seeds_to_try <= 0:
        print("Khoảng seed không hợp lệ. Thoát.")
        exit()

    num_processes = multiprocessing.cpu_count()
    # Giới hạn số process nếu tổng số seed quá ít
    if total_seeds_to_try < num_processes:
        num_processes = total_seeds_to_try
    
    print(f"Sử dụng {num_processes} process để tìm kiếm.\n")

    # Chia đều công việc cho các process
    # seeds_per_process = (total_seeds_to_try + num_processes - 1) // num_processes # Làm tròn lên
    
    # Cách chia đơn giản hơn
    base_seeds_per_process = total_seeds_to_try // num_processes
    extra_seeds = total_seeds_to_try % num_processes

    processes = []
    result_queue = multiprocessing.Queue()
    current_s_start = seed_lower_bound

    for i in range(num_processes):
        seeds_for_this_process = base_seeds_per_process
        if extra_seeds > 0:
            seeds_for_this_process += 1
            extra_seeds -= 1
        
        s_start = current_s_start
        s_end = s_start + seeds_for_this_process - 1
        
        if s_start > seed_upper_bound : # Không còn seed để gán
            break

        # Đảm bảo s_end không vượt quá giới hạn trên
        s_end = min(s_end, seed_upper_bound)

        # print(f"Process {i+1} sẽ thử khoảng [{s_start}, {s_end}] (tổng {s_end - s_start + 1} seeds)")
        p = multiprocessing.Process(target=solve_for_seed_range, args=(s_start, s_end, result_queue, i+1))
        processes.append(p)
        p.start()
        
        current_s_start = s_end + 1


    found_flag = None
    active_processes = num_processes

    # Đợi kết quả từ các process
    # Cách đơn giản: đợi lần lượt từng process
    # for p_item in processes:
    #     p_item.join() # Đợi process này kết thúc
    #     # Sau khi join, kiểm tra queue. Cách này không dừng sớm được.

    # Cách tốt hơn để dừng sớm:
    processes_finished_count = 0
    while processes_finished_count < len(processes):
        try:
            # Đợi kết quả từ queue với timeout nhỏ để không block quá lâu
            # và có thể kiểm tra điều kiện dừng các process khác
            res = result_queue.get(timeout=1) # Lấy kết quả từ queue
            if res is not None: # Tìm thấy FLAG
                found_flag = res
                print(f"\n!!! FLAG ĐÃ ĐƯỢC TÌM THẤY BỞI MỘT PROCESS !!!")
                break # Thoát vòng lặp chờ kết quả
            else: # Một process đã hoàn thành mà không tìm thấy gì
                processes_finished_count +=1
                # print(f"Một process đã hoàn thành, còn lại {len(processes) - processes_finished_count} processes đang chạy.")
        except multiprocessing.queues.Empty: # queue.Empty là một exception
            # Queue rỗng, tiếp tục đợi hoặc kiểm tra xem có nên dừng không
            pass
        except Exception as e_queue: # Bắt các lỗi khác của queue
            print(f"Lỗi khi lấy từ queue: {e_queue}")
            break

        # Nếu đã tìm thấy flag, dừng các process còn lại
        if found_flag is not None:
            break
            
    # Dọn dẹp: dừng các process còn lại nếu flag đã được tìm thấy
    print("\nĐang dừng các process còn lại (nếu có)...")
    for p_item in processes:
        if p_item.is_alive():
            try:
                p_item.terminate() # Gửi tín hiệu dừng
                p_item.join(timeout=5) # Đợi một chút cho process tự dừng
                if p_item.is_alive(): # Nếu vẫn còn chạy
                    print(f"Process {p_item.pid} không tự dừng, sẽ kill.")
                    p_item.kill() # Buộc dừng nếu terminate không thành công
                    p_item.join() # Đảm bảo đã kill
            except Exception as e_term:
                print(f"Lỗi khi dừng process {p_item.pid}: {e_term}")
    
    print("\n--- KẾT QUẢ CUỐI CÙNG ---")
    if found_flag:
        print("FLAG tìm được:", found_flag)
    else:
        print("Không tìm thấy FLAG nào trong khoảng seed đã thử.")