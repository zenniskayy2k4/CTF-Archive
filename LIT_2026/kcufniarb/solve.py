code = r"""----------]<-----<-----------<--------<------->>>>+[<<<++++,+++,-----------,<+++,>,<---,>>-------------,+++++++,+++++++++++,++++++++++,-----,-----,+++++,+++++,-------------------,---,++++++,----------,<-----------,>>,-,-,<+++++++,++++++++,-------------,<--,---,-----------,>>,<<++++++,>>+,<------,"""

# Reverse Brainfuck command meanings
trans = str.maketrans({
    "<": ">",
    ">": "<",
    "+": "-",
    "-": "+",
    "[": "]",
    "]": "[",
    ",": ".",
    ".": ",",
})

bf = code.translate(trans)
print("[+] Normal BF:")
print(bf)

# Brainfuck interpreter
tape = [0] * 30000
ptr = 0
ip = 0
out = []

# Build bracket map
stack = []
jump = {}

for i, c in enumerate(bf):
    if c == "[":
        stack.append(i)
    elif c == "]":
        j = stack.pop()
        jump[i] = j
        jump[j] = i

while ip < len(bf):
    c = bf[ip]

    if c == ">":
        ptr += 1
    elif c == "<":
        ptr -= 1
    elif c == "+":
        tape[ptr] = (tape[ptr] + 1) % 256
    elif c == "-":
        tape[ptr] = (tape[ptr] - 1) % 256
    elif c == ".":
        out.append(chr(tape[ptr]))
    elif c == "[":
        if tape[ptr] == 0:
            ip = jump[ip]
    elif c == "]":
        if tape[ptr] != 0:
            ip = jump[ip]

    ip += 1

print("[+] Output:")
print("".join(out))