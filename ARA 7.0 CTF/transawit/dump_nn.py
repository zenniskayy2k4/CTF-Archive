from fontTools.ttLib import TTFont

# Load font trùm cuối
font = TTFont("font_1.otf")
cmap = font['cmap'].getBestCmap()

print("=== BẢNG CMAP (Phím bấm -> Trạng thái đầu) ===")
for code, name in cmap.items():
    if name != ".notdef":
        print(f"Gõ phím '{chr(code)}' (U+{code:04X}) -> Trạng thái: {name}")

print("\n=== BẢNG GSUB (Luồng chạy của Neural Network) ===")
if 'GSUB' in font:
    for lookup in font['GSUB'].table.LookupList.Lookup:
        if lookup.LookupType == 4: # Nối chữ (Ligatures)
            for subtable in lookup.SubTable:
                for first_glyph, ligatures in subtable.ligatures.items():
                    for lig in ligatures:
                        components = [first_glyph] + lig.Component
                        print(f"{' + '.join(components)} -> {lig.LigGlyph}")
        elif lookup.LookupType == 1: # Thay thế đơn (Single Sub)
            for subtable in lookup.SubTable:
                for in_glyph, out_glyph in subtable.mapping.items():
                    print(f"{in_glyph} -> {out_glyph}")