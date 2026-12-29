from Crypto.Util.number import bytes_to_long, long_to_bytes

# Dữ liệu đề bài
n = 108060031931266353758801330782473639320039225201311917178449705019176660696244872351271382486864507377607807538618062847665115562029186118435965272613853246476229261400861607263122402792644231190189479726984543802757846539830277258662001776505200445021146928156972061161319057790512542181820218329738735817807
e = 3
c = 35206819339893907336494615892057518513822045161270940158652465601734232456291839056724687268299554962036867600134414352958227233119753596732990280926429231664024190715399158871202902926306011250791055458127032071779165148941963844831178079841569649237141334724999982272097984941577177737390876499409965164511
flag_length = 37

prefix = b"SDGCTF_SECURE_MSG_V1::"
suffix = b"::END"

# Xây dựng m_constant bằng cách nhét các byte 0 (Null) vào vị trí của Flag
m_constant = bytes_to_long(prefix + b"\x00" * flag_length + suffix)
# Flag sẽ được chèn vào đúng vị trí nhờ m_multiplier
m_multiplier = 256^len(suffix)

# Thiết lập hệ phương trình
P.<x> = PolynomialRing(Zmod(n))
f = (m_constant + x * m_multiplier)^e - c

# Chuẩn hóa (monic) đa thức
f = f.monic()

# X là giới hạn lớn nhất mà biến x có thể chạm tới
X_bound = 256^flag_length

# TỐI ƯU HÓA: epsilon=0.035 giúp lattice dimension siêu nhỏ, chạy cực mượt
roots = f.small_roots(X=X_bound, beta=1, epsilon=0.035)

if roots:
    flag_int = int(roots[0])
    print("Flag:", long_to_bytes(flag_int).decode())
else:
    print("\nKhông tìm thấy. Hãy kiểm tra lại prefix/suffix.")