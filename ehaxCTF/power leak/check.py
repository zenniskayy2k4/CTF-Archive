import pandas as pd
import hashlib

def solve():
    print("[*] Đang đọc dữ liệu từ power_traces.csv ...")
    df = pd.read_csv('power_traces.csv')
    
    # Lấy trung bình theo từng (position, guess, sample) để triệt tiêu nhiễu ngẫu nhiên
    avg_traces = df.groupby(['position', 'guess', 'sample'])['power_mW'].mean().unstack()
    
    secret = ""
    positions = sorted(df['position'].unique())
    
    print("[*] Đang phân tích tìm đỉnh điện năng dương (Positive Spike)...")
    for pos in positions:
        traces = avg_traces.loc[pos]
        
        # Đường baseline là mức tiêu thụ điện trung vị của tất cả các Guess
        baseline = traces.median(axis=0)
        
        # Chỉ tìm các đỉnh NHÔ LÊN (traces - baseline). 
        # Không dùng .abs() để tránh bị lừa bởi các nhiễu rớt điện áp (negative noise drops).
        positive_diffs = (traces - baseline).max(axis=1)
        
        # Ký tự đúng là ký tự có đỉnh điện năng dương vọt lên cao nhất
        best_guess = positive_diffs.idxmax()
        secret += str(best_guess)
        
        print(f" -> Vị trí {pos}: Ký tự {best_guess} (Peak vượt baseline: +{positive_diffs[best_guess]:.2f} mW)")
        
    print(f"\n[+] Chuỗi Secret tìm được: {secret}")
    
    # Hash chuỗi secret bằng SHA256 để lấy flag
    sha256_hash = hashlib.sha256(secret.encode()).hexdigest()
    flag = f"EHAX{{{sha256_hash}}}"
    
    print(f"[+] Flag cuối cùng: {flag}")

if __name__ == "__main__":
    solve()