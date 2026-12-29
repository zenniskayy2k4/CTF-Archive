#!/usr/bin/env python3
import ast
import itertools
import subprocess
import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'code.py'
src = open(path, 'r', encoding='utf-8').read().strip()

# The file is one huge eval(<string builder>).  Evaluate only the argument
# to the outer eval, so the generated checker code is revealed but not run.
mod = ast.parse(src)
call = mod.body[0].value
stage1 = eval(compile(ast.Expression(call.args[0]), '<outer-eval-arg>', 'eval'))
print('[+] deobfuscated checker:')
print(stage1)

# Solve the checker constraints.
solutions = []
for f4 in '0123456789':
    for f6 in '0123456789':
        for f11 in '0123456789':
            for f13 in '0123456789':
                f = ['?'] * 14
                f[0] = str(True)[-1]
                f[1:3] = list(str(5**2 * 2))
                f[3] = 't'
                f[4] = f4
                f[5] = 'r'
                f[6] = f6
                f[7] = chr(ord(f[0]) - 2)
                f[8] = '_'
                f[9] = 's'
                f[11] = f11
                f[12] = 'k'
                f[13] = f13
                d = int(f6)
                if d == 0:
                    continue
                tmp = str(None)[::-d][:2]
                if len(tmp) != 2 or tmp[0] != f[0]:
                    continue
                f[10] = tmp[1]
                f = ''.join(f)
                try:
                    T = [
                        f[8] == '_',
                        5**2 * 2 == int(f[1:3]),
                        f[0] == str(True)[-1],
                        'reset' == f[5] + f[0] + f[9] + f[0] + f[3],
                        f[12] + f[int(f[-1]) ** 2] == str(credits).strip()[4:6],
                    ]
                    F = [
                        int(f[4]) + int(f[6]) != int(f[11]),
                        ord(f[7]) + 2 != ord(f[0]),
                        int(f[11]) % 2,
                        str(None)[::-int(f[6])][:2] != f[0] + f[10],
                        int(f[6]) ** int(f[int(f[6])]) > int(f[-1]),
                    ]
                except Exception:
                    continue
                if all(T) and not any(F):
                    solutions.append(f)

print('[+] raw candidates:')
for s in solutions:
    print('   ', s)

# The only meaningful leetspeak candidate is esoteric_snake.
flag_inner = 'e50t3r1c_sn4k3'
print('[+] accepted input:', flag_inner)
print('[+] flag: gaslightCTF{%s}' % flag_inner)
