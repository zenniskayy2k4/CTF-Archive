import json
import z3
from pwn import remote, context
from srdnlengarble import BinaryGate
from fhaes import FHAES
from srdnlengarble.garble import Evaluator as OriginalEvaluator
from srdnlengarble.circuits.optimized_sbox import OptimizedSBox

context.log_level = 'info'

class ExploitEvaluator(OriginalEvaluator):
    def __init__(self, channel):
        super().__init__(channel)
        self.delta = None
        self.and_trace =[]
        self.enc_start_gate = -1
        
    def and_gate(self, x, y):
        gate0 = self.channel.read_wire()
        gate1 = self.channel.read_wire()
        gate_num = self.current_gate()
        
        # Leaking Garbler delta: x == 0 and y == 0
        if x == 0 and y == 0:
            self.delta = gate0 ^ gate1
            print(f"[+] Successfully extracted Garbler Delta: {hex(self.delta)}")
            
        def eval_and(A, B):
            g = gate_num.to_bytes(16, 'big')
            hashA, hashB = self.hash_wires([A, B], g)
            L = hashA if (A & 1) == 0 else hashA ^ gate0
            R = hashB if (B & 1) == 0 else hashB ^ gate1
            return L ^ R ^ (A * (B & 1))

        # Harvest runtime values logic (16 bytes * 34 AND gates per S-box = 544)
        if self.delta is not None and self.enc_start_gate != -1 and self.enc_start_gate <= gate_num < self.enc_start_gate + 544:
            D = self.delta
            
            # Trace all 4 possible boolean inputs configurations
            O00 = eval_and(x, y)
            O10 = eval_and(x ^ D, y)
            O01 = eval_and(x, y ^ D)
            O11 = eval_and(x ^ D, y ^ D)
            
            if O01 == O10 and O01 == O11: val_A, val_B = 1, 1
            elif O00 == O01 and O00 == O11: val_A, val_B = 0, 1
            elif O00 == O10 and O00 == O11: val_A, val_B = 1, 0
            elif O00 == O01 and O00 == O10: val_A, val_B = 0, 0
            else: 
                val_A, val_B = 0, 0
                
            self.and_trace.append((val_A, val_B))
            
        return eval_and(x, y)

def solve_key_byte(observed_and_inputs):
    U = {f"U{i}": z3.Bool(f'U{i}') for i in range(8)}
    vars = U.copy()
    solver = z3.Solver()
    
    def parse_and_add(line):
        line = line.strip()
        if not line or "=" not in line: return
        lhs, rhs = line.split(" = ")
        lhs = lhs.strip()
        rhs = rhs.strip()
        if " + " in rhs: 
            x, y = rhs.split(" + ")
            vars[lhs] = vars[x] != vars[y]  # Logical XOR
        elif " # " in rhs: 
            x, y = rhs.split(" # ")
            vars[lhs] = vars[x] == vars[y]  # Logical XNOR
        elif " x " in rhs:
            x, y = rhs.split(" x ")
            expected_A, expected_B = observed_and_inputs.pop(0)
            solver.add(vars[x] == bool(expected_A))
            solver.add(vars[y] == bool(expected_B))
            vars[lhs] = z3.And(vars[x], vars[y])
            
    # Trace identical to target implementations
    for line in OptimizedSBox.top_forward.strip().split("\n"): 
        parse_and_add(line)
    vars["D"] = vars["U7"]
    for line in OptimizedSBox.shared.strip().split("\n"): 
        parse_and_add(line)
        
    if solver.check() != z3.sat: return 0
    model = solver.model()
    
    res = 0
    for i in range(8):
        if z3.is_true(model[U[f"U{7-i}"]]):
            res |= (1 << i)
    return res

def transpose(m):
    return [m[4 * j + i] for i in range(4) for j in range(4)]

def main():
    payload =[
        {'type': 'XOR', 'inputs': ['x0', 'x0'], 'output': 'z'},
        {'type': 'NOT', 'inputs': ['z'], 'output': 'y0_not'},
        {'type': 'AND', 'inputs': ['z', 'y0_not'], 'output': 'dump'}
    ]
    for i in range(128):
        payload.append({'type': 'XOR', 'inputs':['z', 'z'], 'output': f'y{i}'})

    fhaes = FHAES()
    ct_bytes = fhaes.evaluator_bytes(16)
    ct_new_bytes = fhaes.output_bytes(16)
    pt_bytes = fhaes.decrypt(ct_bytes)
    pt_new_bytes = fhaes.custom_circuit(pt_bytes, payload)
    
    # Pre-compute internal gate offset logically to reliably track AES state S-Boxes
    enc_start_gate = sum(1 for g in fhaes.binary_circuit.gates if isinstance(g, BinaryGate.And))
    
    for x, y in zip(fhaes.encrypt(pt_new_bytes), ct_new_bytes):
        x == y
    binary_circuit = fhaes.binary_circuit
    
    payload_str = json.dumps(payload).encode().hex()
    
    print("[+] Connecting to target...")
    io = remote("fhaes.challs.srdnlen.it", 1337)
    io.recvuntil(b"Enter circuit name and args (hex encoded JSON): ")
    io.sendline(b"custom_circuit " + payload_str.encode())
    
    from srdnlengarble import Receiver, PwnToolsChannel
    channel = PwnToolsChannel(io)
    
    print("[+] Reading Garbler key labels...")
    key_evaluator = channel.read_wires(128)
    
    receiver = Receiver(channel) # Reads the first P OT
    io.recvline_contains(b"Sending evaluator input wires for ct")
    
    print("[+] Starting OT Protocol phase...")
    evaluator_wires = receiver.receive([0] * 128)
    
    io.recvline_contains(b"Evaluating circuit...")
    evaluator = ExploitEvaluator(channel)
    evaluator.enc_start_gate = enc_start_gate
    
    print("[+] Tracing and executing Garbled Circuit locally...")
    binary_circuit.eval(evaluator, key_evaluator, evaluator_wires)
    print(f"[+] Evaluation complete. Harvested {len(evaluator.and_trace)} boolean runtime variables.")
    
    key_bytes_transposed = []
    print("[+] Reversing first-round S-Boxes variables via Z3 solver...")
    
    # Extract correctly in exact chunks of 34 AND gates per S-box 
    for i in range(16):
        chunk = evaluator.and_trace[i*34:(i+1)*34]
        kb = solve_key_byte(chunk)
        key_bytes_transposed.append(kb)
        
    key_bytes = transpose(key_bytes_transposed)
    recovered_key = bytes(key_bytes).hex()

    print(f"[!] Target AES Key successfully extracted: {recovered_key}")
    
    # 1. Send an empty line to break out of the server's `while True` loop
    io.sendlineafter(b"Enter circuit name and args", b"")
    
    # 2. Now the server will ask for the key guess, so we submit it
    io.sendlineafter(b"Enter your guess for the key (hex):", recovered_key.encode())
    
    print("\n" + io.recvall().decode())

if __name__ == "__main__":
    main()