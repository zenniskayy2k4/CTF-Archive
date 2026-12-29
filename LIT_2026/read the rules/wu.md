## How it works

The GIF contains **64 animation frames**. Although each frame is `384×384`, every logical cell is rendered as a uniform `6×6` block, so the actual cellular automaton is a `64×64` grid.

For every transition from frame (t) to frame (t+1):

1. Read the eight neighbors of every cell.
2. Wrap coordinates around the edges using toroidal indexing.
3. Encode those eight binary states as an 8-bit number.
4. Associate that neighborhood number with the cell’s state in the next frame.

The animation provides enough observations to recover all **256 outputs** of the cellular automaton’s Boolean rule table, with no conflicting transitions.

The supplied text file contains every integer from `0` through `255` exactly once, so it is a permutation used to reorder those 256 rule bits. 

The challenge does not specify which neighbor corresponds to which bit in the 8-bit neighborhood index. The solver therefore tries all:

```text
8! = 40320
```

possible neighbor-bit assignments. For each assignment, it:

```python
message_bits = recovered_rule[permutation]
message = pack_bits_msb_first(message_bits)
```

The correct assignment produces:

```text
LITCTF{th3_fl4g_1s_in_th3_ru1e5}
```