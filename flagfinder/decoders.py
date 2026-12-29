import base64
import binascii
import codecs
import re
import urllib.parse

# Batas agar decode tidak mahal pada token sangat panjang.
MAX_TOKEN_LEN = 4096
MIN_TOKEN_LEN = 8

# Pola kasar "mirip flag" untuk menyaring hasil brute force.
_FLAGISH_RE = re.compile(r"[A-Za-z0-9_]{2,30}\{[^{}\n]{3,200}\}")


def _is_plausible(text: str) -> bool:
    """Heuristic: decoded text should be mostly printable and not empty."""
    if not text or len(text) > MAX_TOKEN_LEN:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    return printable / max(len(text), 1) >= 0.85


def _safe_decode_bytes(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data.decode("latin-1")
        except Exception:
            return None
    return text if _is_plausible(text) else None


def _looks_like_flag(text: str) -> bool:
    return bool(_FLAGISH_RE.search(text))


def decode_base64(token: str) -> str | None:
    # base64 butuh kelipatan 4; coba tambahkan padding.
    s = token.strip()
    if not re.fullmatch(r"[A-Za-z0-9+/=_\-]+", s):
        return None
    # urlsafe variant
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            padded = s + "=" * (-len(s) % 4)
            out = _safe_decode_bytes(decoder(padded, validate=False))
            if out and out != s:
                return out
        except Exception:
            continue
    return None


def decode_base32(token: str) -> str | None:
    s = token.strip().upper().replace(" ", "")
    if not re.fullmatch(r"[A-Z2-7=]+", s):
        return None
    try:
        padded = s + "=" * (-len(s) % 8)
        out = _safe_decode_bytes(base64.b32decode(padded, casefold=True))
        return out if out and out != token else None
    except Exception:
        return None


def decode_base85(token: str) -> str | None:
    s = token.strip()
    if len(s) < 8 or not re.fullmatch(r"[!-u~\s]+", s):
        return None
    # Hindari false positive dari teks biasa.
    if not any(c in s for c in "~^<>{}`|"):
        return None
    for decoder in (base64.a85decode, base64.b85decode):
        try:
            out = _safe_decode_bytes(decoder(s, adobe=False))
            if out and out != token:
                return out
        except Exception:
            continue
    return None


def decode_hex(token: str) -> str | None:
    s = token.strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    # dukung pemisah umum: spasi, titik dua, dash, 0x berulang
    cleaned = re.sub(r"[\s:,\-]", "", s)
    cleaned = re.sub(r"(?i)0x", "", cleaned)
    if len(cleaned) < 8 or len(cleaned) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        return None
    try:
        out = _safe_decode_bytes(binascii.unhexlify(cleaned))
        return out if out and out != token else None
    except Exception:
        return None


def decode_url(token: str) -> str | None:
    if "%" not in token and "+" not in token:
        return None
    out = urllib.parse.unquote(token)
    out2 = urllib.parse.unquote_plus(token)
    for cand in (out, out2):
        if cand != token and _is_plausible(cand):
            return cand
    return None


def decode_rot13(token: str) -> str | None:
    # ROT13 hanya bermakna jika ada huruf.
    if not re.search(r"[A-Za-z]", token):
        return None
    out = codecs.decode(token, "rot_13")
    if out == token:
        return None
    # Hindari noise: terima jika hasilnya terlihat seperti format flag.
    if _looks_like_flag(out):
        return out
    return None


def decode_caesar(token: str):
    """Coba semua shift Caesar (selain 0/13) dan yield yang mirip flag."""
    if not re.search(r"[A-Za-z]", token):
        return
    for shift in range(1, 26):
        if shift == 13:
            continue  # sudah ditangani rot13
        out_chars = []
        for c in token:
            o = ord(c)
            if 65 <= o <= 90:
                out_chars.append(chr(65 + ((o - 65 - shift) % 26)))
            elif 97 <= o <= 122:
                out_chars.append(chr(97 + ((o - 97 - shift) % 26)))
            else:
                out_chars.append(c)
        out = "".join(out_chars)
        if out != token and _looks_like_flag(out):
            yield f"caesar-{shift}", out


def decode_atbash(token: str) -> str | None:
    if not re.search(r"[A-Za-z]", token):
        return None
    out_chars = []
    for c in token:
        o = ord(c)
        if 65 <= o <= 90:
            out_chars.append(chr(65 + (25 - (o - 65))))
        elif 97 <= o <= 122:
            out_chars.append(chr(97 + (25 - (o - 97))))
        else:
            out_chars.append(c)
    out = "".join(out_chars)
    if out != token and _looks_like_flag(out):
        return out
    return None


def decode_rot47(token: str) -> str | None:
    # ROT47 bekerja pada karakter ASCII printable 33-126.
    if not any(33 <= ord(c) <= 126 for c in token):
        return None
    out = []
    for c in token:
        o = ord(c)
        if 33 <= o <= 126:
            out.append(chr(33 + ((o - 33 + 47) % 94)))
        else:
            out.append(c)
    out = "".join(out)
    if out != token and _looks_like_flag(out):
        return out
    return None


_ALPHABET_B58 = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_ALPHABET_B58)}


def decode_base58(token: str) -> str | None:
    s = token.strip()
    if len(s) < 8 or len(s) > MAX_TOKEN_LEN:
        return None
    if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", s):
        return None
    # hindari false positive dari kata biasa
    if not any(c in s for c in "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkm"):
        return None
    try:
        num = 0
        for ch in s.encode("ascii"):
            num = num * 58 + _B58_INDEX[ch]
        # konversi ke bytes
        if num == 0:
            raw = b"\x00"
        else:
            raw = num.to_bytes((num.bit_length() + 7) // 8, "big")
        # leading '1' = leading zero byte
        n_pad = len(s) - len(s.lstrip("1"))
        raw = (b"\x00" * n_pad) + raw
        out = _safe_decode_bytes(raw)
        return out if out and out != token else None
    except Exception:
        return None


def decode_reverse(token: str) -> str | None:
    out = token[::-1]
    if out == token:
        return None
    # Hanya berguna bila hasil terlihat seperti flag.
    if "{" in out and "}" in out:
        return out
    return None


def decode_binary(token: str) -> str | None:
    # Token biner seperti 01100110... (kelipatan 8)
    s = token.strip()
    if not re.fullmatch(r"[01 ]{16,}", s):
        return None
    bits = s.replace(" ", "")
    if len(bits) % 8 != 0 or len(bits) > MAX_TOKEN_LEN * 8:
        return None
    try:
        data = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
        out = _safe_decode_bytes(data)
        return out if out else None
    except Exception:
        return None


def decode_hex_escapes(token: str) -> str | None:
    s = token.strip()
    # \xNN atau 0xNN,0xNN atau %NN berulang
    patterns = [
        r'(?:\\x[0-9a-fA-F]{2})+',
        r'(?:0x[0-9a-fA-F]{2}[,\s]*)+',
    ]
    for pat in patterns:
        m = re.search(pat, s)
        if not m:
            continue
        chunk = m.group(0)
        hexes = re.findall(r'[0-9a-fA-F]{2}', chunk)
        if len(hexes) < 4:
            continue
        try:
            data = bytes(int(h, 16) for h in hexes)
            out = _safe_decode_bytes(data)
            if out and _looks_like_flag(out):
                return out
        except Exception:
            continue
    return None


def decode_unicode_escapes(token: str) -> str | None:
    s = token.strip()
    if '\\u' not in s and '\\U' not in s and '\\x' not in s:
        return None
    if not re.search(r'(?:\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|\\x[0-9a-fA-F]{2})', s):
        return None
    try:
        out = bytes(s, 'utf-8').decode('unicode_escape')
    except Exception:
        return None
    if out != s and _is_plausible(out) and _looks_like_flag(out):
        return out
    return None


def decode_octal(token: str) -> str | None:
    s = token.strip()
    # format: \NNN\NNN atau spasi-pisah oktal
    if re.fullmatch(r'(?:\\[0-7]{1,3})+', s):
        parts = re.findall(r'\\([0-7]{1,3})', s)
    elif re.fullmatch(r'[0-7 ]{8,}', s):
        parts = [p for p in s.split() if p]
    else:
        return None
    if len(parts) < 4:
        return None
    try:
        data = bytes(int(p, 8) for p in parts)
        out = _safe_decode_bytes(data)
        if out and (_looks_like_flag(out) or out != token):
            # terima kalau flag-like; atau kalau printable umum
            if _looks_like_flag(out) or _is_plausible(out):
                return out
    except Exception:
        return None
    return None


_MORSE = {
    '.-':'A','-...':'B','-.-.':'C','-..':'D','.':'E','..-.':'F','--.':'G','....':'H',
    '..':'I','.---':'J','-.-':'K','.-..':'L','--':'M','-.':'N','---':'O','.--.':'P',
    '--.-':'Q','.-.':'R','...':'S','-':'T','..-':'U','...-':'V','.--':'W','-..-':'X',
    '-.--':'Y','--..':'Z','-----':'0','.----':'1','..---':'2','...--':'3','....-':'4',
    '.....':'5','-....':'6','--...':'7','---..':'8','----.':'9',
    '.-.-.-':'.','--..--':',','..--..':'?','-.-.--':'!','-..-.':'/','-.--.':'(',
    '-.--.-':')','.-...':'&',':---:':':','-.-.-.':';','-...-':'=','.-.-.':'+',
    '-....-':'-','..--.-':'_','.-..-.':'"','...-..-':'$','.--.-.':'@',
    '.----.':"'",'---...':':','/':' '
}


def decode_morse(token: str) -> str | None:
    s = token.strip()
    if len(s) < 8:
        return None
    # harus didominasi titik/dash/spasi/slash
    if not re.fullmatch(r'[\s./\-]+', s):
        return None
    if not re.search(r'[.\-]{1,7}', s):
        return None
    # normalisasi pemisah
    s = s.replace('/', ' / ')
    words = []
    for word in s.strip().split(' / '):
        chars = []
        for part in word.split():
            if part in _MORSE:
                chars.append(_MORSE[part])
            else:
                return None
        if chars:
            words.append(''.join(chars))
    out = ' '.join(words)
    if out and _looks_like_flag(out):
        return out
    # juga coba tanpa spasi kata (kadang flag tanpa spasi)
    compact = ''.join(words)
    if compact and _looks_like_flag(compact):
        return compact
    return None


def _token_to_bytes(token: str) -> bytes | None:
    """Coba interpret token sebagai hex atau base64 untuk kebutuhan XOR."""
    s = token.strip()
    # hex
    cleaned = re.sub(r"[\s:,\-]", "", s)
    cleaned = re.sub(r"(?i)0x", "", cleaned)
    if len(cleaned) >= 8 and len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        try:
            return binascii.unhexlify(cleaned)
        except Exception:
            pass
    # base64
    if re.fullmatch(r"[A-Za-z0-9+/=_\-]{8,}", s):
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                padded = s + "=" * (-len(s) % 4)
                data = decoder(padded, validate=False)
                if data:
                    return data
            except Exception:
                continue
    return None


def decode_xor_single_byte(token: str):
    """Brute force XOR single-byte pada token yang bisa diparse sebagai bytes."""
    data = _token_to_bytes(token)
    if not data or len(data) < 4 or len(data) > 2048:
        return
    # Hindari token yang sudah jelas teks flag biasa.
    try:
        as_text = data.decode("utf-8", errors="ignore")
    except Exception:
        as_text = ""
    for key in range(1, 256):
        xored = bytes(b ^ key for b in data)
        out = _safe_decode_bytes(xored)
        if not out or out == as_text:
            continue
        if _looks_like_flag(out):
            yield f"xor(0x{key:02x})", out


DECODERS = [
    ("base64", decode_base64),
    ("base32", decode_base32),
    ("base58", decode_base58),
    ("base85", decode_base85),
    ("hex", decode_hex),
    ("hex-escape", decode_hex_escapes),
    ("unicode-escape", decode_unicode_escapes),
    ("octal", decode_octal),
    ("url", decode_url),
    ("rot13", decode_rot13),
    ("rot47", decode_rot47),
    ("atbash", decode_atbash),
    ("reverse", decode_reverse),
    ("binary", decode_binary),
    ("morse", decode_morse),
]


def _yield_decoded(name: str, out):
    """Normalisasi hasil decoder: string tunggal atau iterable (name, text)."""
    if out is None:
        return
    if isinstance(out, str):
        if out:
            yield name, out
        return
    # iterable dari (name, text)
    for item in out:
        if not item:
            continue
        n, t = item
        if t:
            yield n, t


def decode_candidates(token: str):
    """
    Yield (encoding_name, decoded_text) for plausible decodes.
    The original token is NOT yielded.
    """
    if not token or len(token) < MIN_TOKEN_LEN or len(token) > MAX_TOKEN_LEN:
        return
    for name, fn in DECODERS:
        try:
            out = fn(token)
        except Exception:
            out = None
        yield from _yield_decoded(name, out)

    # Brute force yang menghasilkan banyak kandidat (disaring oleh pola flag-like).
    try:
        for item in decode_caesar(token) or []:
            yield item
    except Exception:
        pass
    try:
        for item in decode_xor_single_byte(token) or []:
            yield item
    except Exception:
        pass
