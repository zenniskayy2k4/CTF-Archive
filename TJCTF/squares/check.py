import re
from sympy import Matrix

def solve_ctf():
    with open('out.txt', 'r') as f:
        data = f.read()

    data = re.sub(r'\\', '', data)

    # Tìm p
    p_match = re.search(r'p\s*=\s*(\d+)', data)
    p = int(p_match.group(1))

    # Tìm vector c
    c_str = re.search(r'c\s*=\s*\[(.*?)\]', data, re.DOTALL).group(1)
    c_list = [int(x) for x in c_str.replace('\n', '').split(',')]

    # Tìm ma trận M
    m_str = re.search(r'M\s*=\s*\[\s*\[(.*?)\]\n\]', data + "\n]", re.MULTILINE | re.DOTALL)
    if not m_str:
        # Fallback regex nếu format m_str bị trễ
        m_str = re.search(r'M\s*=\s*\[(.*?)\]\n\w', data, re.MULTILINE | re.DOTALL)
        m_content = m_str.group(1)
    else:
        m_content = m_str.group(1)

    m_rows = m_content.replace('[', '').split(']')
    M_list = []
    for row in m_rows:
        row_cleaned = row.strip()
        if row_cleaned:
            M_list.append([int(x) for x in row_cleaned.split()])

    # Xây dựng phương trình bằng Sympy
    M = Matrix(M_list)
    c = Matrix(c_list)

    # A = (M + M.T) mod p
    A = (M + M.T).applyfunc(lambda x: x % p)
    
    # b = 2c mod p
    b = (2 * c).applyfunc(lambda x: x % p)

    # 3. Giải phương trình A * x = b (mod p)
    # Tính ma trận nghịch đảo của A trong modulo p
    A_inv = A.inv_mod(p)
    
    # x = A^-1 * b (mod p)
    x = (A_inv * b).applyfunc(lambda val: val % p)

    # 4. Decode flag
    flag = "".join([chr(val) for val in x])
    print(f"Flag: {flag}")

if __name__ == "__main__":
    solve_ctf()