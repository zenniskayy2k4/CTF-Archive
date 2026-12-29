dna = "ACTCTACGAGTCTACAGAGTCGTCGTATCAGTCTCACGTGAGCGAGTATACAGTGTCGAGCGTGCGACTCGCTACAGAGTCGCTGTAGCACGAGTCTAGTGTGTCGATCGAGTGTAGTCTGTCGTCGTCGCTGTAGCACGAGTATAGTCTGTCGTAGTAGCAGTATGATAGAGCA"

# Table row=prev_base, col=digit(0,1,2), value=curr_base
encode_table = {
    'A': {0: 'C', 1: 'G', 2: 'T'},
    'C': {0: 'G', 1: 'T', 2: 'A'},
    'G': {0: 'T', 1: 'A', 2: 'C'},
    'T': {0: 'A', 1: 'C', 2: 'G'}
}

# Reverse: (prev, curr) -> digit
decode_table = {}
for prev, mapping in encode_table.items():
    for digit, curr in mapping.items():
        decode_table[(prev, curr)] = digit

# Giải mã ra chuỗi ternary
ternary = []
for i in range(1, len(dna)):
    digit = decode_table[(dna[i-1], dna[i])]
    ternary.append(str(digit))

ternary_str = ''.join(ternary)

# Thử nhóm 6 digits/char
chars = []
for i in range(0, len(ternary_str), 6):
    chunk = ternary_str[i:i+6]
    if len(chunk) == 6:
        chars.append(chr(int(chunk, 3)))
print(''.join(chars))