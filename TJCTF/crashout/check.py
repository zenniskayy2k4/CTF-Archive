import unicodedata

ciphertext = "Ỉ H̰OP̀É ÎM̊ OKAỸ ḂÜT̄ Ỉ ŇËẼD̄ H̃ȨL̂ṔṔP̌"
normalized = unicodedata.normalize('NFD', ciphertext)

# Tách riêng chữ cái gốc và mảng số diacritic
bases = []
diacritics = []

for char in normalized:
    code = ord(char)
    if 'A' <= char <= 'Z' or char == ' ':
        bases.append(char)
    elif 0x0300 <= code <= 0x036F:
        diacritics.append(code - 0x0300)

print("Base chars:", "".join(bases))
print("Diacritics:", diacritics)

# Thử Shift từng chữ cái gốc dựa theo số diacritic của nó
flag = ""
diacritic_idx = 0

for base in bases:
    if base == ' ':
        flag += '_'
        continue
    
    if diacritic_idx < len(diacritics):
        shift = diacritics[diacritic_idx]
        diacritic_idx += 1
        
        # Xử lý Underscrolls (48 và 39 là dấu gạch dưới)
        if shift == 48 or shift == 39:
            flag += "_"
        else:
            # Shift Base character đi 'shift' bước (Caesar Shift)
            # Thử Trừ (-) hoặc Cộng (+) shift mod 26
            new_char_ord = (ord(base) - 65 - shift) % 26 + 65
            flag += chr(new_char_ord)

print("Thử giải mã Shift:", flag)