import re
from pwn import *
import base64
import binascii
import json
from pathlib import Path

context.log_level = 'error'

# --- Cấu hình ---
host = '34.131.41.57'
port = 1337
STATE_FILE = Path(__file__).with_name("answer_state.json")

AMBIGUOUS_CANDIDATES = {
    "generally, the primary entry point script name in python?": ["__name__==__main__", "__name__==\"__main__\"", "__name__=='__main__'", "if__name__==__main__", "if__name__==\"__main__\":", "main", "main.py", "__main__", "__main__.py", "__main__py", "__name__", "name", "mainpy"],
    "global initialization function in python is dunder what?": ["init", "__init__", "__init__.py", "new", "__new__", "name", "__name__", "main", "__main__", "initpy", "globals", "__globals__"],
    "3 dollars minus 3 dollars gives a currency value of?": ["free", "0.00", "0dollars", "zerodollars", "none", "nothing", "0", "zero"],
    "3 converted to hexadecimal is 3, what is zero in hex?": ["0x0", "00", "0", "zero", "0h"],
    "3 divided by 30 is what decimal value?": ["0.1", "0.10", ".1", "0.100"],
    "_ is a character. group of 8 bits is equivalent to what?(don't use space in between number and word.)": ["1character", "1byte"],
}

CONVERSION_CANDIDATES = [
    (r'sixty\s+seconds', 'conv::seconds_to_minute', ["1_minute", "1_min", "1minute", "1min", "1.00minute", "1.0minute", "oneminute", "minute", "1minutes", "60s", "60sec"]),
    (r'group\s+of\s+8\s+bits', 'conv::eight_bits', ["1_byte", "1_character", "1byte", "1.00byte", "onebyte", "byte", "1character", "character", "8bits"]),
    (r'6\.022\s*x\s*10\^23\s+particles', 'conv::avogadro', ["1_mole", "1_mol", "1mole", "1mol", "1.00mole", "onemole", "mole", "mol", "avogadro", "6.022e23"]),
    (r'5,?280\s+feet', 'conv::feet_to_mile', ["1_mile", "1_mi", "1mile", "1mi", "1.00mile", "onemile", "mile", "mi", "1miles"]),
    (r'28\.35\s+grams', 'conv::grams_to_ounce', ["1_ounce", "1_oz", "1ounce", "1oz", "1.00ounce", "oneounce", "ounce", "oz", "1ounces"]),
]

def normalize_question(s):
    return re.sub(r'\s+', ' ', s.strip().lower())

def load_answer_state():
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text(encoding='utf-8'))
            if isinstance(data, dict):
                data.setdefault("index", {})
                data.setdefault("locked", {})
                return data
        except Exception:
            pass
    return {"index": {}, "locked": {}}

def save_answer_state(state):
    try:
        STATE_FILE.write_text(json.dumps(state, indent=2), encoding='utf-8')
    except Exception:
        pass

ANSWER_STATE = load_answer_state()

def pick_stateful_candidate(state_key, options):
    locked = ANSWER_STATE.get("locked", {})
    if state_key in locked:
        return locked[state_key], state_key

    idx_map = ANSWER_STATE.setdefault("index", {})
    idx = idx_map.get(state_key, 0) % len(options)
    return options[idx], state_key

def pick_ambiguous_answer(question):
    key = normalize_question(question)
    options = AMBIGUOUS_CANDIDATES.get(key)
    if not options:
        return None, None
    return pick_stateful_candidate(key, options)

def update_ambiguous_state(question_key, answer_used, is_correct):
    if not question_key:
        return

    if is_correct:
        ANSWER_STATE.setdefault("locked", {})[question_key] = answer_used
    else:
        ANSWER_STATE.setdefault("locked", {}).pop(question_key, None)
        idx_map = ANSWER_STATE.setdefault("index", {})
        idx_map[question_key] = idx_map.get(question_key, 0) + 1
    save_answer_state(ANSWER_STATE)

def atbash(s):
    res = ""
    for char in s:
        if 'a' <= char <= 'z': res += chr(ord('a') + (ord('z') - ord(char)))
        elif 'A' <= char <= 'Z': res += chr(ord('A') + (ord('Z') - ord(char)))
        else: res += char
    return res

MORSE_CODE_DICT = {'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.', 'F': '..-.', 'G': '--.', 'H': '....', 'I': '..', 'J': '.---', 'K': '-.-', 'L': '.-..', 'M': '--', 'N': '-.', 'O': '---', 'P': '.--.', 'Q': '--.-', 'R': '.-.', 'S': '...', 'T': '-', 'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-', 'Y': '-.--', 'Z': '--..', '1': '.----', '2': '..---', '3': '...--', '4': '....-', '5': '.....', '6': '-....', '7': '--...', '8': '---..', '9': '----.', '0': '-----', ',': '--..--', '.': '.-.-.-', '?': '..--..', '/': '-..-.', '-': '-....-', '(': '-.--.', ')': '-.--.-', "'": '.----.'}
REVERSE_MORSE = {v: k for k, v in MORSE_CODE_DICT.items()}

def decode_morse(s):
    return " ".join(["".join([REVERSE_MORSE.get(c, '') for c in word.split()]) for word in s.split(' / ')])

def encode_morse(s):
    return " ".join([MORSE_CODE_DICT.get(c.upper(), '') for c in s])

def identify_and_decode(msg):
    msg = msg.strip()
    if all(c in '.- /\' ' for c in msg) and ('.' in msg or '-' in msg):
        return decode_morse(msg), "morse"
    if all(c in '01 ' for c in msg) and len(msg.replace(" ","")) >= 8:
        try:
            n = int(msg.replace(" ", ""), 2)
            return n.to_bytes((n.bit_length() + 7) // 8, 'big').decode(), "binary"
        except: pass
    hex_clean = msg.replace(" ", "")
    if all(c in '0123456789abcdefABCDEF' for c in hex_clean) and len(hex_clean) >= 4:
        try: return binascii.unhexlify(hex_clean).decode(), "hex"
        except: pass
    try:
        if len(msg) % 4 == 0 and any(c.isupper() for c in msg):
            decoded = base64.b64decode(msg).decode()
            if all(ord(c) < 128 for c in decoded): return decoded, "base64"
    except: pass
    dec_atbash = atbash(msg)
    if any(w in dec_atbash.lower() for w in["the", "is", "python", "what", "given", "generally", "global"]):
        return dec_atbash, "atbash"
    return msg, "plain"

def encode_answer(ans, mode, original_msg):
    if mode == "base64": return base64.b64encode(ans.encode()).decode()
    if mode == "hex":
        h = binascii.hexlify(ans.encode()).decode()
        if " " in original_msg:
            return " ".join(h[i:i+2] for i in range(0, len(h), 2))
        return h
    if mode == "binary": return ' '.join(format(ord(x), '08b') for x in ans)
    if mode == "morse": return encode_morse(ans)
    if mode == "atbash": return ans
    return ans

def solve_trivia(question):
    q = question.lower().strip()
    has_char_prefix = q.startswith("_ is a character.")

    for pattern, state_key, options in CONVERSION_CANDIDATES:
        if re.search(pattern, q):
            if has_char_prefix:
                options = [f"_{o}" for o in options] + options
            return pick_stateful_candidate(state_key, options)

    ambiguous_answer, ambiguous_key = pick_ambiguous_answer(question)
    if ambiguous_answer is not None:
        return ambiguous_answer, ambiguous_key
    
    # === 1. KIỂM TRA LUẬT CỨNG TRƯỚC (Để không bị đụng regex toán) ===
    rules =[
        (("3 dollars", "minus", "currency"), "zero"),  # Bẫy currency
        (("zero", "hex"), "zero"),
        
        # Bẫy Python Atbash
        (("global", "initialization", "dunder what"), "init"),
        (("dunder what",), "init"),
        (("primary", "entry", "script"), "__main__.py"),
        (("throwaway",), "_"),
        (("dummy", "double"), "__"),
        
        # Kiến thức chung
        (("undersea", "german", "boat", "triple"), "U-100"),
        (("german", "boat"), "U-Boat"),
        (("selena",), "Gomez"),
        (("llama",), "Alpaca"),
        (("billions", "hertz"), "Gigahertz"),
        (("billion", "cycles"), "GHz"),
        (("nh3",), "Ammonia"),
        (("single-celled organism", "alters", "shape"), "Amoeba"),
        (("latin", "water"), "Aqua"),
        (("artery", "heart"), "Aorta"),
        (("largest continent",), "Asia"),
        (("south pole",), "Antarctica"),
        (("sydney",), "Australia"),
        (("amazon",), "Anaconda"),
        (("sahara",), "Africa"),
        (("egyptian", "library"), "Alexandria"),
        (("georgia",), "Atlanta"),
        (("unicode", "zero"), "U+0030"),
        (("mathematics", "unknown"), "Algebra"),
        (("surname", "gonzalo"), "Gonzalez"),
    ]

    for keywords, ans in rules:
        if all(k in q for k in keywords):
            return ans, None

    # 1024-based storage unit ladder with adaptive output format (word, decimal unit, binary unit).
    unit_match = re.search(r'1024\s+([a-z]*bytes?)\s+is\s+equivalent', q)
    if unit_match:
        unit = unit_match.group(1).rstrip('s')
        next_unit = {
            'byte': ('kilobyte', 'KB', 'KiB'),
            'kilobyte': ('megabyte', 'MB', 'MiB'),
            'megabyte': ('gigabyte', 'GB', 'GiB'),
            'gigabyte': ('terabyte', 'TB', 'TiB'),
            'terabyte': ('petabyte', 'PB', 'PiB'),
            'petabyte': ('exabyte', 'EB', 'EiB'),
            'exabyte': ('zettabyte', 'ZB', 'ZiB'),
            'zettabyte': ('yottabyte', 'YB', 'YiB'),
        }
        if unit in next_unit:
            full, dec_short, bin_short = next_unit[unit]
            options = [
                f"1_{full}",
                f"1_{dec_short.lower()}",
                f"1_{dec_short}",
                f"1_{bin_short.lower()}",
                f"1_{bin_short}",
                f"1.00{full}",
                f"one{full}",
                f"1{dec_short}",
                f"1{dec_short.lower()}",
                f"1{full}",
                f"1{full}s",
                f"1{unit}",
                f"1{bin_short}",
                f"1{bin_short.lower()}",
                f"1.024{dec_short.lower()}",
                f"1.024{full}",
                dec_short,
                dec_short.lower(),
                full,
                f"{full}s",
                bin_short,
                bin_short.lower(),
            ]
            if has_char_prefix:
                options = [f"_{o}" for o in options] + options
            return pick_stateful_candidate(f"1024::{unit}", options)

    # === 2. GIẢI TOÁN HỌC TỰ ĐỘNG ===
    nums = re.findall(r'\d+', q)
    if len(nums) >= 2 and any(op in q for op in["divided", "plus", "minus", "sum"]):
        a, b = int(nums[0]), int(nums[1])
        if "divided" in q:
            res = a / b
            return (str(int(res)) if res.is_integer() else str(res)), None
        if "plus" in q or "sum" in q: return str(a + b), None
        if "minus" in q: return str(a - b), None

    # === 3. GIẢI OCTAL "LÁCH LUẬT SERVER" (72 -> 090) ===
    octal_match = re.search(r'(\d+)\s+octal\s+digits\s+for\s+the\s+number\s+(\d+)', q)
    if octal_match:
        digits, num = int(octal_match.group(1)), int(octal_match.group(2))
        fake_octal = (num // 8) * 10
        return str(fake_octal).zfill(digits), None

    # Nếu vẫn sót câu nào đó thì trả lời nhanh để tránh TIME IS UP.
    print(f"\n[!] CÂU HỎI MỚI: {question}")
    return "zero", None

# --- Main ---
r = remote(host, port)
r.recvuntil(b"begin...")
r.sendline(b"")

try:
    while True:
        r.recvuntil(b"--- Question", timeout=10)
        r.recvuntil(b"Message: ")
        encoded_msg = r.recvline().strip().decode()
        decoded_msg, mode = identify_and_decode(encoded_msg)
        print(f"\n[*] Q: {decoded_msg} ({mode})")
        
        answer, ambiguous_key = solve_trivia(decoded_msg)
        final_payload = encode_answer(answer, mode, encoded_msg)
        
        r.sendlineafter(b"Answer > ", final_payload.encode())
        print(f"[*] Sent ({mode}): {final_payload}")
        
        resp = r.recvline(timeout=1).decode(errors='ignore')
        if not resp.strip():
            resp = (resp + r.recvline(timeout=1).decode(errors='ignore')).strip()
        print(f"[*] Server: {resp.strip()}")
        update_ambiguous_state(ambiguous_key, answer, "[+] CORRECT" in resp)
        if "WRONG" in resp or "TIME" in resp:
            break
except Exception:
    pass
finally:
    r.close()