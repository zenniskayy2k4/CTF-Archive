import fitz  # PyMuPDF
import re

pdf_path = "The Complete Works of Aristotle.pdf"

# Cipher: (Trang, Từ)
# Cấu trúc mới: (Trang, Từ thứ mấy, Số từ rác cần bỏ qua)
# Trang 30 và 260 chạy chuẩn -> offset = 0
# Trang 27 bị dính chữ "Part" và "7" ở đầu -> offset = 2
cipher = [
    (30, 7, 0), 
    (260, 22, 0), 
    (27, 5, 2)
]

def get_word_exact(page_num, target_idx, offset):
    try:
        doc = fitz.open(pdf_path)
        page = doc[page_num - 1]
        
        # Lấy các từ và tọa độ
        raw_words = page.get_text("words")
        
        # Cắt lề trên 8% và lề dưới 8% để loại bỏ số trang/header chuẩn
        page_height = page.rect.height
        top_margin = page_height * 0.08    
        bottom_margin = page_height * 0.92 
        
        valid_words = []
        for w in raw_words:
            y0, y1 = w[1], w[3]
            text = w[4]
            
            # Chỉ lấy chữ nằm trong vùng nội dung
            if y0 > top_margin and y1 < bottom_margin:
                # Xóa dấu câu, giữ lại chữ và số
                clean_text = re.sub(r'[^A-Za-z0-9]', '', text)
                if clean_text:
                    valid_words.append(clean_text)
        
        # CỘNG THÊM OFFSET VÀO VỊ TRÍ TÌM KIẾM
        adjusted_idx = target_idx + offset
        
        if adjusted_idx <= len(valid_words):
            # Index mảng bắt đầu từ 0 nên phải trừ đi 1
            return valid_words[adjusted_idx - 1]
        else:
            return "<Thiếu từ>"
            
    except Exception as e:
        return f"<Lỗi: {e}>"

# --- THỰC THI GIẢI MÃ ---
flag_words = []
for p, w, offset in cipher:
    word = get_word_exact(p, w, offset)
    flag_words.append(word.lower())

# Định dạng thành câu hoàn chỉnh
flag_sentence = " ".join(flag_words).capitalize()

print("Flag: " + flag_sentence)