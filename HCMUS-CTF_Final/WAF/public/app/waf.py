import re


def waf_filter(query: str) -> bool:
    if len(query) > 2048:
        return False

    folded = re.sub(r"/\*.*?\*/|--[^\r\n]*|#[^\r\n]*", "", query, flags=re.S)
    compact = re.sub(r"\s+", "", folded).lower()

    blocked = [
        r";", r"--", r"/\*", r"\*/",
        r"\bunion\b", r"\bselect\b", r"\binsert\b", r"\bupdate\b",
        r"\bdelete\b", r"\bdrop\b", r"\bcreate\b", r"\balter\b",
        r"\battach\b", r"\bpragma\b", r"\bvacuum\b", r"\breindex\b",
        r"\bimport\b", r"\btransaction\b", r"\bsavepoint\b",
        r"information_schema", r"sqlite_(master|schema|temp_master)",
        r"pg_catalog", r"\bmysql\b",
        r"\bchar\s*\(", r"\bprintf\s*\(", r"\bconcat\s*\(",
        r"\bconcat_ws\s*\(", r"\bgroup_concat\s*\(", r"\bhex\s*\(",
        r"\bunhex\s*\(", r"\bquote\s*\(", r"\bunicode\s*\(",
        r"\bunistr\s*\(", r"\bzeroblob\s*\(", r"\brandomblob\s*\(",
        r"\bascii\s*\(", r"\bord\s*\(",
        r"'", r"`", r"0x[0-9a-f]+", r"[xX]\s*'[0-9a-fA-F]+'",
        r"\|\|",
        r"/proc", r"/dev", r"/etc", r"/var", r"/tmp", r"/home", r"/root",
        r"flag", r"ctf", r"password", r"secret", r"\bkey\b", r"token",
    ]
    for pat in blocked:
        if re.search(pat, folded, re.IGNORECASE) or re.search(pat, compact, re.IGNORECASE):
            return False
    string_literals = re.findall(r'"((?:[^"]|"")*)"', folded)
    for literal in string_literals:
        literal = literal.replace('""', '"')
        if re.fullmatch(r"(?:%s)+", literal):
            continue
        if len(literal) > 2:
            return False


    return True
