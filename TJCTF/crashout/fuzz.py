hidden_values = [9, 48, 0, 1, 2, 10, 3, 7, 8, 4, 9, 12, 8, 3, 4, 3, 39, 2, 1, 1, 12]

# Map các số 0-12 thành chữ cái tạm thời (A, B, C...) để làm substitution cipher
pattern_string = ""
for v in hidden_values:
    if v == 48 or v == 39:
        pattern_string += "_"
    else:
        # Ánh xạ theo Alphabet (v=0 -> A, v=1 -> B, v=2 -> C...)
        pattern_string += chr(v + 65)

print("Pattern Cryptogram:", pattern_string)
# Output sẽ là: J_ABCKDHIEJMIDED_CBBM