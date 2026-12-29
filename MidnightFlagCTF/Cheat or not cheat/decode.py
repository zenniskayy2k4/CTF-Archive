import marshal
import dis

# File game.pyc thường có header 16 bytes ở Python 3
with open("game.exe_extracted/game.pyc", "rb") as f:
    f.read(16) # Bỏ qua header
    try:
        code_obj = marshal.load(f)
        dis.dis(code_obj)
    except Exception as e:
        print(f"Lỗi: {e}. Có thể file đã bị PyArmor làm rối.")