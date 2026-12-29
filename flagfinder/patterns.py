import re

# Pola flag umum untuk CTF/LKS. Gunakan flag non-greedy dan batasi panjang agar
# tidak memakan seluruh file saat kurung penutup tidak ada.
DEFAULT_PATTERNS = [
    r"flag\{[^{}\n]{1,200}\}",
    r"ctf\{[^{}\n]{1,200}\}",
    r"lks\d*\{[^{}\n]{1,200}\}",          # umum dipakai latihan/lomba lokal (termasuk LKS26/LKS2026)
    r"lkss\d*\{[^{}\n]{1,200}\}",
    r"lksit\d*\{[^{}\n]{1,200}\}",
    r"picoCTF\{[^{}\n]{1,200}\}",
    r"HTB\{[^{}\n]{1,200}\}",
    r"THM\{[^{}\n]{1,200}\}",
    r"DUCTF\{[^{}\n]{1,200}\}",
    r"gemastik\{[^{}\n]{1,200}\}",
    r"hacktoday\{[^{}\n]{1,200}\}",
    r"jctf\{[^{}\n]{1,200}\}",
    r"ctfr\{[^{}\n]{1,200}\}",
    r"compfest\{[^{}\n]{1,200}\}",
    r"findit\{[^{}\n]{1,200}\}",
    r"ara\d*\{[^{}\n]{1,200}\}",
    r"hology\{[^{}\n]{1,200}\}",
    r"ifest\{[^{}\n]{1,200}\}",
    r"techcomfest\{[^{}\n]{1,200}\}",
    r"slashroot\{[^{}\n]{1,200}\}",
]

# Mode longgar: apa_saja{...} tetapi tetap konservatif.
LOOSE_PATTERN = r"[A-Za-z][A-Za-z0-9_]{1,30}\{[^{}\n]{3,200}\}"


def build_patterns(custom=None, loose=False):
    """Return list of compiled regex patterns."""
    raw = list(DEFAULT_PATTERNS)
    if loose:
        raw.append(LOOSE_PATTERN)
    if custom:
        raw.extend(custom)
    # dedupe while preserving order
    seen = set()
    out = []
    for p in raw:
        if p not in seen:
            seen.add(p)
            out.append(re.compile(p, re.IGNORECASE))
    return out
