import angr
import claripy
import sys

def solve():
    proj = angr.Project('black_ledger', auto_load_libs=False)

    # The input is 32 bytes
    chars = [claripy.BVS(f'c_{i}', 8) for i in range(32)]
    
    # We already know bytes 16-31 are 'utinyroutes1701!'
    known_suffix = b"utinyroutes1701!"
    for i in range(16):
        chars[16 + i] = claripy.BVV(known_suffix[i], 8)
        
    input_ast = claripy.Concat(*chars)
    
    # Create the state
    state = proj.factory.entry_state(stdin=input_ast)
    
    # Add constraints that bytes 0-15 are printable
    for i in range(16):
        state.solver.add(chars[i] >= 0x20)
        state.solver.add(chars[i] <= 0x7e)
        
    # We want to find the path that prints "Passphrase accepted"
    # Or just simulate until it reaches the branch
    
    # To make it faster, we can also constrain the output flag.
    # The flag is printed at the end. 
    # Let's just find the path that prints "Passphrase accepted" first.
    simgr = proj.factory.simulation_manager(state)
    
    print("[*] Starting symbolic execution...")
    # Find the address of "Passphrase accepted" block. 
    # We'll just define a find function that looks for success string in stdout
    def is_successful(state):
        stdout = state.posix.dumps(sys.stdout.fileno())
        return b"Passphrase accepted" in stdout

    def is_failed(state):
        stdout = state.posix.dumps(sys.stdout.fileno())
        # "painted chest" or "dust" or any known fail strings
        return b"dust" in stdout or b"sea took them" in stdout or b"wrong" in stdout or b"Wrong" in stdout

    simgr.explore(find=is_successful, avoid=is_failed)
    
    if simgr.found:
        found_state = simgr.found[0]
        passphrase = found_state.solver.eval(input_ast, cast_to=bytes)
        print(f"[*] Found valid passphrase: {passphrase}")
        print(f"[*] Stdout output: {found_state.posix.dumps(sys.stdout.fileno())}")
    else:
        print("[-] No path found")

if __name__ == '__main__':
    solve()
