import uharfbuzz as hb

# Load file font gốc đã trích xuất
blob = hb.Blob.from_file_path("NeuralFont.otf")
face = hb.Face(blob)
font = hb.Font(face)

def test_input(text):
    buf = hb.Buffer()
    buf.add_str(text)
    buf.guess_segment_properties()
    # Harfbuzz sẽ chạy qua các quy luật GSUB ở đây
    hb.shape(font, buf)
    
    # In ra tên các Glyph (trạng thái) cuối cùng
    infos = buf.glyph_infos
    print(f"Input: {text}")
    print("Trạng thái:", [font.glyph_to_string(info.codepoint) for info in infos])
    print("-" * 30)

# Thử nghiệm
test_input("ARA7{")
test_input("ARA7{test}")
