#!/usr/bin/env python3
import dis
import io
from contextlib import redirect_stdout

import checker


def op(symbol, a, b):
    if symbol == "+":
        return a + b
    if symbol == "&":
        return a & b
    if symbol == "|":
        return a | b
    if symbol == "^":
        return a ^ b
    if symbol == "<<":
        return a << b
    if symbol == ">>":
        return a >> b
    if symbol == "*":
        return a * b
    raise ValueError(symbol)


def eval_block(block, x):
    ip_by_offset = {ins.offset: i for i, ins in enumerate(block)}
    env = {"ok": True, "x": x}
    stack = []
    ip = 0

    while ip < len(block):
        ins = block[ip]
        name = ins.opname

        if name == "LOAD_FAST":
            stack.append(env[ins.argval])
        elif name == "LOAD_CONST":
            stack.append(ins.argval)
        elif name == "COPY":
            stack.append(stack[-ins.arg])
        elif name == "TO_BOOL":
            stack[-1] = bool(stack[-1])
        elif name == "POP_TOP":
            stack.pop()
        elif name == "UNARY_INVERT":
            stack.append(~stack.pop())
        elif name == "BINARY_OP":
            b = stack.pop()
            a = stack.pop()
            stack.append(op(ins.argrepr, a, b))
        elif name == "COMPARE_OP":
            b = stack.pop()
            a = stack.pop()
            if ins.argrepr != "==":
                raise ValueError(ins.argrepr)
            stack.append(a == b)
        elif name == "POP_JUMP_IF_FALSE":
            value = stack.pop()
            if not value:
                ip = ip_by_offset[ins.argval]
                continue
        elif name == "STORE_FAST":
            env[ins.argval] = stack.pop()
            if ins.argval == "ok":
                return env["ok"]
        else:
            raise ValueError(f"unsupported instruction: {ins}")

        ip += 1

    raise ValueError("block did not store ok")


def extract_blocks():
    ins = list(dis.get_instructions(checker.check))
    blocks = []
    i = 0
    while i < len(ins) - 3:
        if (
            ins[i].opname == "LOAD_FAST"
            and ins[i].argval == "data"
            and ins[i + 1].opname == "LOAD_CONST"
            and isinstance(ins[i + 1].argval, int)
            and ins[i + 2].opname == "BINARY_SUBSCR"
            and ins[i + 3].opname == "STORE_FAST"
            and ins[i + 3].argval == "x"
        ):
            index = ins[i + 1].argval
            start = i + 4
            end = start
            while not (ins[end].opname == "STORE_FAST" and ins[end].argval == "ok"):
                end += 1
            blocks.append((index, ins[start : end + 1]))
            i = end + 1
        else:
            i += 1
    return sorted(blocks)


def main():
    flag = bytearray()
    for index, block in extract_blocks():
        candidates = [x for x in range(256) if eval_block(block, x)]
        if len(candidates) != 1:
            raise SystemExit(f"byte {index}: candidates={candidates}")
        flag.append(candidates[0])

    s = flag.decode()
    print(s)

    with redirect_stdout(io.StringIO()) as out:
        result = checker.check(s)
    print(out.getvalue().strip())
    print(result)


if __name__ == "__main__":
    main()
