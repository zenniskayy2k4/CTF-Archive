import sys

def bf_to_c(bf_code):
    header = "#include <stdio.h>\n#include <stdlib.h>\n\nint main() {\n    unsigned char tape[30000] = {0};\n    unsigned char *ptr = tape;\n"
    footer = "\n    return 0;\n}\n"
    
    # Bản đồ chuyển đổi lệnh
    lookup = {
        '>': '++ptr;',
        '<': '--ptr;',
        '+': '++*ptr;',
        '-': '--*ptr;',
        '.': 'putchar(*ptr);',
        ',': '*ptr = getchar();',
        '[': 'while (*ptr) {',
        ']': '}'
    }
    
    c_code = header
    for char in bf_code:
        if char in lookup:
            c_code += "    " + lookup[char] + "\n"
    
    return c_code + footer

# Chạy: python convert.py input.bf > output.c
if __name__ == "__main__":
    with open(sys.argv[1], 'r') as f:
        print(bf_to_c(f.read()))