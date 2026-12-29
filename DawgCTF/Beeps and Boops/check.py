import librosa

def load_mapping(filename):
    char_to_note = {}
    note_to_char = {}
    with open(filename, 'r', encoding='utf-8') as f:
        for line in f:
            if ' - ' in line:
                parts = line.strip().split(' - ', 1)
                note = parts[0].strip()
                char = parts[1].strip()
                if char == 'nothing': char = ''
                char_to_note[char] = note
                note_to_char[note] = char
    return char_to_note, note_to_char

def main():
    char_to_note, note_to_char = load_mapping('Old_Notes.txt')
    
    # Chuỗi nốt thô từ script dò BPM
    raw_string = "Pv8vO^R;ZDz^FzPCYvPFMO0CXYvvTDzF:"
    
    # Sửa lỗi máy tính bắt nhầm nốt trầm thành hài âm (Harmonic errors)
    corrections = {
        1: 'a',   # Index 1: v -> a (Dawg)
        3: 'g',   # Index 3: v -> g (Dawg)
        17: 'a',  # Index 17: v -> a (MaD3)
        26: 'a',  # Index 26: v -> a (MacH1n3)
        27: 'c'   # Index 27: v -> c (MacH1n3)
    }
    
    flag = ""
    for i, char in enumerate(raw_string):
        if i in corrections:
            flag += corrections[i]
            continue
            
        note = char_to_note.get(char)
        if note:
            # Lùi 1 quãng tám (-12 bán âm) cho các nốt bị lệch
            midi = librosa.note_to_midi(note.replace('♯', '#'))
            real_note = librosa.midi_to_note(midi - 12).replace('♯', '#')
            flag += note_to_char.get(real_note, "?")
        else:
            flag += char
            
    print("FLAG:", flag)

if __name__ == "__main__":
    main()