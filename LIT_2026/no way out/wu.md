# LITCTF 2026 — No Way Out

## Challenge

**Category:** Misc / Web puzzle  
**Title:** No Way Out  
**Description:** `Can you complete the form?`

The challenge is implemented as a Google Form. The intended trick is that Google Forms embeds the complete form model in the page source, including answer validation rules, multiple-choice branching destinations, hidden section text, and section-to-section routing.

## 1. Locate the embedded form model

Open the form source and search for:

```javascript
var FB_PUBLIC_LOAD_DATA_ = ...;
```

The value assigned to this variable is a large JSON-compatible array. The form items are stored inside:

```python
data[1][1]
```

Each item contains fields such as:

```text
[item_id, title, description, item_type, question_data, next_section_id, ...]
```

For section headers, `item_type == 8`. For multiple-choice questions, the option list contains the destination section ID for each answer.

## 2. Recover the first flag fragment

The first question is:

```text
What's the first part of the flag?
```

Its validation rule contains:

```text
[2, 100, ["LITCTF{y0u_"], "nope, that's wrong"]
```

Therefore the first fragment is:

```text
LITCTF{y0u_
```

The key observation is that the expected answer is included directly in the client-side form definition.

## 3. Recover the seven branching characters

The next seven questions are named:

```text
What's the next letter of the flag (1/7)
...
What's the next letter of the flag (7/7)
```

Every question has the choices `a-z` and `0-9`. Each option is stored approximately as:

```text
[choice_text, null, destination_section_id, null, 0]
```

For each question, all wrong answers point to the same trap section:

```text
588010028
```

Exactly one answer points somewhere else. That unique destination reveals the correct character.

| Position | Correct choice | Destination |
|---:|:---:|---:|
| 1/7 | `3` | `1527147756` |
| 2/7 | `s` | `1296961281` |
| 3/7 | `c` | `297773969` |
| 4/7 | `4` | `-2` |
| 5/7 | `p` | `1783720492` |
| 6/7 | `e` | `1064430230` |
| 7/7 | `d` | `1444905174` |

In Google Forms routing, `-2` represents continuing through the normal form flow, while the other 35 answers still point to the trap.

The seven characters are therefore:

```text
3sc4ped
```

Combining this with the first fragment gives:

```text
LITCTF{y0u_3sc4ped
```

## 4. Interpret the trap hint

The destination after the seventh character contains:

```text
You're trapped here. You can still access the past, but not the future.
```

The visible form UI does not provide a useful forward route. However, the complete collection of past and hidden sections remains available inside `FB_PUBLIC_LOAD_DATA_`.

One hidden section contains:

```text
_th3_f0rm_
```

This is the middle fragment of the flag.

At this point:

```text
LITCTF{y0u_3sc4ped_th3_f0rm_
```

## 5. Reconstruct the final section graph

Several hidden sections contain two-character strings. Some are decoys, while one chain eventually reaches the `Congratulations!` section.

The relevant section objects are:

```text
1296629308: "8x" -> 2010153874
2010153874: "6b" -> 833955148
833955148 : "c9" -> 1776398253
1776398253: "q3" -> 1693122907
1693122907: "x4" -> 1775038352
1775038352: Congratulations -> "}"
```

Following the directed edges produces:

```text
8x -> 6b -> c9 -> q3 -> x4 -> }
```

Thus the final suffix is:

```text
8x6bc9q3x4}
```

Other fragments such as `y6`, `w0`, `q7`, `m3`, and `2p` are decoys because their sections do not lead to the terminal congratulations section.

## 6. Final flag

```text
LITCTF{y0u_3sc4ped_th3_f0rm_8x6bc9q3x4}
```

## Automated solver

The included solver performs the following operations automatically:

1. Downloads the public Google Form or reads a saved HTML file.
2. Extracts and JSON-decodes `FB_PUBLIC_LOAD_DATA_`.
3. Finds the longest string beginning with `LITCTF{`.
4. Solves each of the seven multiple-choice questions by finding the unique branch destination.
5. Extracts the underscore-delimited middle fragment.
6. Locates the terminal section containing `}`.
7. Walks the predecessor graph backwards to recover the only two-character chain reaching the terminal section.
8. Concatenates all fragments and prints the flag.

Run directly against the public form:

```bash
python3 solve_no_way_out.py -v
```

Run against saved source:

```bash
curl -L 'https://docs.google.com/forms/d/e/1FAIpQLSefY-2yl4K8sLVPfLC_dP_rcptiC4hIErktvVfPmb5eIT2k-w/viewform' -o form.html
python3 solve_no_way_out.py form.html -v
```

Expected output:

```text
[+] Prefix validation : LITCTF{y0u_
[+] Seven branches   : 3sc4ped
[+] Hidden middle    : _th3_f0rm_
[+] Valid end chain  : 8x6bc9q3x4
[+] Closing fragment : }
[+] Flag: LITCTF{y0u_3sc4ped_th3_f0rm_8x6bc9q3x4}
```
