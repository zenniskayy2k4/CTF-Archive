import json
from datetime import datetime, timedelta

def parse_time(t_str):
    return datetime.strptime(t_str, "%Y-%m-%dT%H:%M")

def main():
    with open('data.json', 'r') as f:
        data = json.load(f)
    
    flag = ""
    employee = data['employees'][0]
    
    for meeting in employee['meetings']:
        if meeting.get('encoded') == True:
            start = parse_time(meeting['start'])
            end = parse_time(meeting['end'])
            
            duration_minutes = int((end - start).total_seconds() / 60)
            
            flag += chr(duration_minutes)
            
    print(f"Flag: {flag}")
    
    # -----------------------------------------
    # YÊU CẦU 2: TÌM KHOẢNG THỜI GIAN RẢNH 30 PHÚT ĐẦU TIÊN (MỞ RỘNG)
    # -----------------------------------------
    # Nếu server yêu cầu tìm khoảng trống 30 phút, ta cần xử lý đệ quy (recursive_rule)
    all_intervals = []
    
    for emp in data['employees']:
        for m in emp['meetings']:
            start = parse_time(m['start'])
            end = parse_time(m['end'])
            all_intervals.append((start, end))
            
            # Xử lý luật lặp đệ quy nếu có
            if 'recursive_rule' in m:
                rule = m['recursive_rule']
                cur_end = end
                for _ in range(rule['repeat']):
                    next_start = cur_end + timedelta(minutes=rule['after_minutes'])
                    next_end = next_start + timedelta(minutes=rule['duration'])
                    all_intervals.append((next_start, next_end))
                    cur_end = next_end
                    
    # Gộp (Merge) tất cả khoảng thời gian bận của mọi người
    all_intervals.sort(key=lambda x: x[0])
    merged_busy = [all_intervals[0]]
    for cur_start, cur_end in all_intervals[1:]:
        last_start, last_end = merged_busy[-1]
        if cur_start <= last_end:
            # Nếu thời gian bận đè lên nhau, lấy điểm kết thúc dài nhất
            merged_busy[-1] = (last_start, max(last_end, cur_end))
        else:
            merged_busy.append((cur_start, cur_end))
            
    # Tìm khoảng thời gian rảnh (khoảng trống giữa các khoảng bận)
    print("[+] Tìm khoảng thời gian rảnh 30 phút...")
    for i in range(len(merged_busy) - 1):
        free_start = merged_busy[i][1]
        free_end = merged_busy[i+1][0]
        free_duration = (free_end - free_start).total_seconds() / 60
        
        if free_duration >= 30:
            print(f"    -> Khoảng rảnh đầu tiên: {free_start.strftime('%Y-%m-%dT%H:%M')} đến {free_end.strftime('%Y-%m-%dT%H:%M')} ({int(free_duration)} phút)")
            break

if __name__ == "__main__":
    main()