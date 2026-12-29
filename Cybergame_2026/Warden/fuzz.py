import angr, claripy
proj = angr.Project('./warden', auto_load_libs=False)
inp = [claripy.BVS(f'b{i}', 8) for i in range(21)]
content = claripy.Concat(*inp, claripy.BVV(b'\n', 8))
state = proj.factory.full_init_state(stdin=angr.SimFile('stdin', content=content, size=22))
for b in inp:
    state.solver.add(b >= 0x20, b <= 0x7e)
sm = proj.factory.simulation_manager(state)
sm.explore(
    find=lambda s: b'VOID INTERFERENCE' in s.posix.dumps(1),
    avoid=lambda s: b'SIGNAL REJECTED' in s.posix.dumps(1)
)
if sm.found:
    sol = sm.found[0]
    print(bytes([sol.solver.eval(b) for b in inp]))