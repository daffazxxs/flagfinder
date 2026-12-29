import os
import re
from dataclasses import dataclass, asdict
from pathlib import Path

from .decoders import decode_candidates
from .extractors import extract_from_path
from .patterns import build_patterns

DEFAULT_MAX_SIZE = 20 * 1024 * 1024  # 20 MB
MAX_DECODE_TOKENS_PER_CHUNK = 4000
MAX_DECODE_TOKENS_PER_CHUNK_DEEP = 12000
DEFAULT_DECODE_DEPTH = 3
DEFAULT_ARCHIVE_DEPTH = 3


@dataclass
class Match:
    file: str
    source: str
    flag: str
    pattern: str
    encoding: str = "plain"
    context: str = ""

    def key(self):
        # Dedupe: flag yang sama di file yang sama.
        return (self.file, self.flag.lower())


def _context(text: str, start: int, end: int, radius: int = 45) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    snippet = text[left:right].replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(text) else ""
    return prefix + snippet + suffix


def _iter_files(target: Path, extensions=None, include_hidden=False):
    if target.is_file():
        yield target
        return

    exts = None
    if extensions:
        exts = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in extensions}

    for root, dirs, files in os.walk(target):
        if not include_hidden:
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            files = [f for f in files if not f.startswith(".")]
        dirs.sort()
        files.sort()
        for name in files:
            path = Path(root) / name
            if exts and path.suffix.lower() not in exts:
                continue
            yield path


def _find_in_text(text: str, patterns, source: str, file_path: str, encoding: str):
    for rx in patterns:
        for m in rx.finditer(text):
            yield Match(
                file=file_path,
                source=source,
                flag=m.group(0),
                pattern=rx.pattern,
                encoding=encoding,
                context=_context(text, m.start(), m.end()),
            )


def _interesting_tokens(text: str, max_tokens: int = MAX_DECODE_TOKENS_PER_CHUNK):
    """Ambil token yang berpotensi berisi flag ter-encode."""
    # Token umum: base64/hex/url/blob panjang.
    seen = set()
    count = 0

    def _emit(token: str):
        nonlocal count
        if not token or token in seen or len(token) < 8 or len(token) > 4096:
            return False
        seen.add(token)
        # Prioritaskan token yang mengandung karakter khas encoding / cukup panjang.
        interesting = (
            any(c in token for c in "+/=_%-")
            or re.fullmatch(r"[0-9a-fA-FxX:,\- ]+", token) is not None
            or re.fullmatch(r"[01 ]+", token) is not None
            or len(token) >= 16
        )
        if not interesting:
            return False
        count += 1
        return True

    for m in re.finditer(r"[A-Za-z0-9+/=_%\-:{}\[\]]{8,}", text):
        raw = m.group(0)
        candidates = [raw]
        # Pecah token seperti "payload=BASE64..." agar bagian encoded ikut dicoba.
        if "=" in raw:
            parts = [p for p in re.split(r"[=:\s,;]", raw) if len(p) >= 8]
            candidates.extend(parts)
        # Pecah wrapper URL param umum
        if "%" in raw and len(raw) > 16:
            candidates.append(raw.strip(".,;\"')("))
        # Jika token mengandung {...}, coba juga bagian dalamnya.
        if "{" in raw and "}" in raw:
            inner = re.findall(r"\{([^{}]{4,200})\}", raw)
            candidates.extend(inner)
        for token in candidates:
            if _emit(token):
                yield token
                if count >= max_tokens:
                    return

    # Token biner dengan spasi (contoh: 01001100 01001011 ...)
    for m in re.finditer(r"(?:[01]{8}[\s:,-]?){2,}", text):
        token = m.group(0).strip()
        if _emit(token):
            yield token
            if count >= max_tokens:
                return

    # Escape-sequence blobs (\xNN..., \uNNNN..., octal)
    for m in re.finditer(r"(?:\\x[0-9a-fA-F]{2}){4,}", text):
        token = m.group(0)
        if _emit(token):
            yield token
            if count >= max_tokens:
                return
    for m in re.finditer(r"(?:\\u[0-9a-fA-F]{4}){4,}", text):
        token = m.group(0)
        if _emit(token):
            yield token
            if count >= max_tokens:
                return
    for m in re.finditer(r"(?:\\[0-7]{2,3}){4,}", text):
        token = m.group(0)
        if _emit(token):
            yield token
            if count >= max_tokens:
                return


def _hinted_xor_b64(text: str, patterns, source: str, file_path: str, add_fn):
    """Cari hint CTF seperti X-Enc: xor-5a-b64 dan coba decode token berlabel/terdekat."""
    # cari key xor dari hint
    key = None
    m = re.search(r'xor[- _]?([0-9a-fA-F]{2})[- _]?b64|b64[- _]?xor[- _]?([0-9a-fA-F]{2})|xor[^0-9a-fA-F]{0,6}0x([0-9a-fA-F]{1,2})', text, re.IGNORECASE)
    if m:
        h = m.group(1) or m.group(2) or m.group(3)
        try:
            key = int(h, 16)
        except Exception:
            key = None
    if key is None:
        # coba hint desimal
        m = re.search(r'xor[^0-9]{0,6}(\d{1,3})', text, re.IGNORECASE)
        if m:
            try:
                k = int(m.group(1))
                if 0 < k < 256:
                    key = k
            except Exception:
                key = None
    if key is None:
        return

    # kumpulkan token base64-like dengan label seq jika ada
    labeled = []

    # line-based: cari seq label lalu ambil token di baris dekatnya
    lines = text.splitlines()
    for i, line in enumerate(lines):
        mseq = re.search(r'(?:seq|part|chunk|index|id)[^\d]{0,20}(\d+)\s*/\s*(\d+)', line, re.IGNORECASE)
        if not mseq:
            continue
        idx = int(mseq.group(1))
        # cari token di baris yang sama atau beberapa baris berikutnya
        window = ' '.join(lines[i:i+4])
        mtok = re.search(r'(?:token|secret|data|payload|value|flag)[^\n\r:=]{0,10}[:=]\s*([A-Za-z0-9+/=_\-]{8,200})', window, re.IGNORECASE)
        if not mtok:
            # fallback: ambil token base64-like pertama di window
            mtok = re.search(r'(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/=_\-]{12,200})(?![A-Za-z0-9+/=_\-])', window)
        if mtok:
            token = mtok.group(1)
            if not any(t == token for _, t in labeled):
                labeled.append((idx, token))

    # pola: seq/part/index label ... token (single-line)
    for mm in re.finditer(r'(?:(?:seq|part|chunk|index|id)[^\n\r]{0,20}?(\d+)\s*/\s*(\d+)[^\n\r]{0,80}?)([A-Za-z0-9+/=_\-]{8,200})', text, re.IGNORECASE):
        idx = int(mm.group(1))
        token = mm.group(3)
        if not any(t == token for _, t in labeled):
            labeled.append((idx, token))

    # juga ambil token base64 umum dari baris yang punya kata token/secret/data
    for mm in re.finditer(r'(?:token|secret|data|payload|value|flag)[^\n\r:=]{0,10}[:=]\s*([A-Za-z0-9+/=_\-]{8,200})', text, re.IGNORECASE):
        token = mm.group(1)
        if not any(t == token for _, t in labeled):
            labeled.append((999, token))

    if not labeled:
        return

    def _decode_one(tok):
        import base64 as _b64
        for dec in (_b64.b64decode, _b64.urlsafe_b64decode):
            try:
                s2 = tok.rstrip('=')
                padded = s2 + '=' * (-len(s2) % 4)
                raw = dec(padded, validate=False)
                if not raw:
                    continue
                out = bytes(c ^ key for c in raw)
                txt = out.decode('utf-8', errors='ignore')
                if txt:
                    return txt
            except Exception:
                continue
        return None

    # coba masing-masing
    decoded_parts = []
    for idx, tok in labeled:
        txt = _decode_one(tok)
        if txt:
            decoded_parts.append((idx, tok, txt))

    # coba gabungan berdasarkan urutan label
    if decoded_parts:
        ordered = sorted(decoded_parts, key=lambda x: x[0])
        combined = ''.join(x[2] for x in ordered)
        enc_name = f"xor(0x{key:02x})+b64-combined"
        for match in _find_in_text(combined, patterns, source, file_path, encoding=enc_name):
            add_fn(match)
        # coba juga urutan kemunculan
        combined2 = ''.join(x[2] for x in decoded_parts)
        if combined2 != combined:
            for match in _find_in_text(combined2, patterns, source, file_path, encoding=enc_name):
                add_fn(match)

    # coba semua token base64-like di teks (tanpa label) digabung
    if not decoded_parts:
        candidates = re.findall(r'(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/=_\-]{12,200})(?![A-Za-z0-9+/=_\-])', text)
        decs = []
        for tok in candidates:
            txt = _decode_one(tok)
            if txt and (re.search(r'[A-Za-z_{}]', txt)):
                decs.append(txt)
        if len(decs) > 1:
            combined = ''.join(decs)
            enc_name = f"xor(0x{key:02x})+b64-combined"
            for match in _find_in_text(combined, patterns, source, file_path, encoding=enc_name):
                add_fn(match)


def _assemble_partial_decodes(text: str, patterns, source: str, file_path: str, add_fn):
    """Gabungkan potongan hasil decode (mis. base64 terpisah) yang membentuk flag utuh."""
    import base64 as _b64

    candidates = []
    # ambil token yang mungkin base64/hex
    for mm in re.finditer(r'(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/=_\-]{12,400})(?![A-Za-z0-9+/=_\-])', text):
        tok = mm.group(1)
        # coba decode
        decoded = None
        # base64
        if re.fullmatch(r'[A-Za-z0-9+/=_\-]+', tok):
            for dec in (_b64.b64decode, _b64.urlsafe_b64decode):
                try:
                    s2 = tok.rstrip('=')
                    padded = s2 + '=' * (-len(s2) % 4)
                    raw = dec(padded, validate=False)
                    txt = raw.decode('utf-8')
                    if txt and all(c.isprintable() or c in '\n\r\t' for c in txt):
                        decoded = ('base64', txt)
                        break
                except Exception:
                    continue
        if decoded is None:
            # hex
            s = tok.strip()
            if re.fullmatch(r'[0-9a-fA-F]+', s) and len(s) % 2 == 0 and len(s) >= 12:
                try:
                    txt = bytes.fromhex(s).decode('utf-8')
                    if txt.isprintable():
                        decoded = ('hex', txt)
                except Exception:
                    pass
        if decoded:
            name, txt = decoded
            # hanya simpan yang relevan: punya { atau } atau terlihat seperti potongan flag
            if '{' in txt or '}' in txt or re.search(r'flag|ctf|lks', txt, re.I):
                candidates.append((name, txt, tok))

    # coba gabungkan token base64 mentah dulu lalu decode
    raw_b64 = re.findall(r'(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/=_\-]{8,400})(?![A-Za-z0-9+/=_\-])', text)
    # filter yang terlihat seperti base64
    b64_like = [t for t in raw_b64 if re.fullmatch(r'[A-Za-z0-9+/=\-_]{8,}', t) and (any(c.isdigit() for c in t) or '=' in t or any(c in t for c in '+/'))]
    for i in range(len(b64_like)):
        combined_raw = ''
        for j in range(i, min(i + 6, len(b64_like))):
            combined_raw += b64_like[j].rstrip('=')
            if j == i:
                continue
            padded = combined_raw + '=' * (-len(combined_raw) % 4)
            for dec in (_b64.b64decode, _b64.urlsafe_b64decode):
                try:
                    raw = dec(padded, validate=False)
                    txt = raw.decode('utf-8', errors='ignore')
                except Exception:
                    continue
                # scan langsung dengan pattern flag
                found = False
                for match in _find_in_text(txt, patterns, source, file_path, encoding='base64-combined'):
                    add_fn(match)
                    found = True
                if found:
                    break

    # coba gabungkan berurutan (window) dari hasil decode individual
    max_n = min(len(candidates), 60)
    items = candidates[:max_n]
    for i in range(len(items)):
        combined = ''
        names = []
        for j in range(i, min(i + 6, len(items))):
            names.append(items[j][0])
            combined += items[j][1]
            if j == i:
                continue
            enc_name = '+'.join(dict.fromkeys(names)) + '-combined'
            for match in _find_in_text(combined, patterns, source, file_path, encoding=enc_name):
                add_fn(match)


def _scan_decoded_text(decoded, enc_name, patterns, source, file_path, add_fn, token, depth, max_depth):
    """Scan hasil decode, lalu coba decode lagi jika masih belum ketemu dan depth memungkinkan."""
    found_any = False
    for match in _find_in_text(decoded, patterns, source, file_path, encoding=enc_name):
        if not match.context:
            match.context = token[:90] + ("..." if len(token) > 90 else "")
        else:
            match.context = f"{match.context} (decoded from {enc_name})"
        add_fn(match)
        found_any = True

    # Layered decode (mis. base64 -> url-encoded flag, atau base64 -> base64).
    # Jangan lanjutkan layering dari hasil brute-force (caesar/atbash/xor/rot13)
    # karena menghasilkan kombinasi noise.
    brute = ("caesar", "atbash", "xor(", "rot13", "rot47", "reverse")
    is_bruteforce = any(enc_name.startswith(b) or enc_name.endswith(b) or f">{b}" in enc_name for b in brute)
    if depth < max_depth and not is_bruteforce:
        for next_name, next_decoded in decode_candidates(decoded):
            # hindari loop/noise sederhana
            if next_decoded == decoded:
                continue
            combined = f"{enc_name}>{next_name}" if enc_name != "plain" else next_name
            _scan_decoded_text(
                next_decoded, combined, patterns, source, file_path, add_fn,
                token=decoded[:90], depth=depth + 1, max_depth=max_depth,
            )

    return found_any


def scan_target(
    target,
    custom_patterns=None,
    loose=False,
    extensions=None,
    include_hidden=False,
    max_size=DEFAULT_MAX_SIZE,
    do_decode=True,
    decode_depth=DEFAULT_DECODE_DEPTH,
    deep=False,
):
    """Scan target path and return (matches, stats)."""
    target = Path(target)
    patterns = build_patterns(custom=custom_patterns, loose=loose)
    # Untuk ROT13 full-text, jangan pakai mode longgar agar tidak menghasilkan mirror-noise.
    rot_patterns = build_patterns(custom=custom_patterns, loose=False) if loose else patterns
    matches = []
    seen = {}  # key -> index in matches
    stats = {
        "target": str(target),
        "files_scanned": 0,
        "files_with_matches": 0,
        "matches": 0,
        "errors": 0,
    }

    files_with_hits = set()

    def _enc_score(enc: str) -> int:
        # Skor lebih kecil = lebih sederhana/bagus.
        if enc == "plain":
            return 0
        return 1 + enc.count(">")

    def _add(match: Match):
        k = match.key()
        if k in seen:
            idx = seen[k]
            existing = matches[idx]
            # Prefer encoding lebih sederhana; kalau sama, prefer sumber lebih spesifik.
            better = False
            if _enc_score(match.encoding) < _enc_score(existing.encoding):
                better = True
            elif _enc_score(match.encoding) == _enc_score(existing.encoding):
                if match.source.count("::") > existing.source.count("::"):
                    better = True
            if better:
                matches[idx] = match
            return
        seen[k] = len(matches)
        matches.append(match)
        files_with_hits.add(match.file)

    for path in _iter_files(target, extensions=extensions, include_hidden=include_hidden):
        stats["files_scanned"] += 1

        # 0) Scan nama file/folder path itu sendiri (kadang flag ada di nama file).
        path_str = str(path)
        for match in _find_in_text(path.name, patterns, f"{path} [filename]", path_str, encoding="plain"):
            _add(match)

        try:
            chunks = list(extract_from_path(path, max_size=max_size))
        except Exception:
            stats["errors"] += 1
            continue

        for source, text in chunks:
            # 1) Scan langsung
            for match in _find_in_text(text, patterns, source, path_str, encoding="plain"):
                _add(match)

            # 2) Scan hasil decode token
            if not do_decode:
                continue

            # ROT13/Caesar full-text (berguna kalau seluruh flag di-shift, termasuk prefix)
            if len(text) <= 200000:
                import codecs as _codecs
                rot = _codecs.decode(text, "rot_13")
                if rot != text:
                    for match in _find_in_text(rot, rot_patterns, source, path_str, encoding="rot13"):
                        _add(match)

                # Caesar brute force full-text (shift selain 13)
                # Hanya jika teks cukup kecil agar murah.
                if len(text) <= 50000:
                    for shift in range(1, 26):
                        if shift == 13:
                            continue
                        out_chars = []
                        for c in text:
                            o = ord(c)
                            if 65 <= o <= 90:
                                out_chars.append(chr(65 + ((o - 65 - shift) % 26)))
                            elif 97 <= o <= 122:
                                out_chars.append(chr(97 + ((o - 97 - shift) % 26)))
                            else:
                                out_chars.append(c)
                        shifted = "".join(out_chars)
                        for match in _find_in_text(shifted, rot_patterns, source, path_str, encoding=f"caesar-{shift}"):
                            _add(match)

                # Atbash full-text
                at_chars = []
                for c in text:
                    o = ord(c)
                    if 65 <= o <= 90:
                        at_chars.append(chr(65 + (25 - (o - 65))))
                    elif 97 <= o <= 122:
                        at_chars.append(chr(97 + (25 - (o - 97))))
                    else:
                        at_chars.append(c)
                at = "".join(at_chars)
                if at != text:
                    for match in _find_in_text(at, rot_patterns, source, path_str, encoding="atbash"):
                        _add(match)

                # ROT47 full-text (umum di CTF)
                r47_chars = []
                for c in text:
                    o = ord(c)
                    if 33 <= o <= 126:
                        r47_chars.append(chr(33 + ((o - 33 + 47) % 94)))
                    else:
                        r47_chars.append(c)
                r47 = "".join(r47_chars)
                if r47 != text:
                    for match in _find_in_text(r47, rot_patterns, source, path_str, encoding="rot47"):
                        _add(match)

            token_limit = MAX_DECODE_TOKENS_PER_CHUNK_DEEP if deep else MAX_DECODE_TOKENS_PER_CHUNK
            # Hint-based decode (mis. X-Enc: xor-5a-b64 + token terpisah)
            _hinted_xor_b64(text, patterns, source, path_str, _add)
            _assemble_partial_decodes(text, patterns, source, path_str, _add)

            for token in _interesting_tokens(text, max_tokens=token_limit):
                for enc_name, decoded in decode_candidates(token):
                    _scan_decoded_text(
                        decoded, enc_name, patterns, source, path_str, _add,
                        token=token, depth=1, max_depth=max(1, decode_depth),
                    )

    matches = _suppress_suffix_duplicates(matches)
    stats["matches"] = len(matches)
    stats["files_with_matches"] = len({m.file for m in matches})
    return matches, stats


def _suppress_suffix_duplicates(matches):
    """Buang match yang hanya potongan suffix dari match lain yang lebih panjang.

    Contoh: FLAG{custom_hit} akan dibuang jika MYFLAG{custom_hit} juga ditemukan
    pada file dan encoding yang sama.
    """
    out = []
    for m in matches:
        mlow = m.flag.lower()
        dominated = False
        for other in matches:
            if other is m:
                continue
            olow = other.flag.lower()
            if (
                (m.file, m.encoding) == (other.file, other.encoding)
                and len(mlow) < len(olow)
                and olow.endswith(mlow)
            ):
                dominated = True
                break
        if not dominated:
            out.append(m)
    return out


def scan_bytes(
    data: bytes,
    source_name: str = "<bytes>",
    custom_patterns=None,
    loose=False,
    do_decode=True,
    decode_depth=DEFAULT_DECODE_DEPTH,
    deep=False,
):
    """Scan raw bytes and return (matches, stats)."""
    from .extractors import extract_from_bytes

    patterns = build_patterns(custom=custom_patterns, loose=loose)
    rot_patterns = build_patterns(custom=custom_patterns, loose=False) if loose else patterns
    matches = []
    seen = {}
    stats = {
        "target": source_name,
        "files_scanned": 1,
        "files_with_matches": 0,
        "matches": 0,
        "errors": 0,
    }

    def _enc_score(enc: str) -> int:
        if enc == "plain":
            return 0
        return 1 + enc.count(">")

    def _add(match: Match):
        k = match.key()
        if k in seen:
            idx = seen[k]
            existing = matches[idx]
            better = False
            if _enc_score(match.encoding) < _enc_score(existing.encoding):
                better = True
            elif _enc_score(match.encoding) == _enc_score(existing.encoding):
                if match.source.count("::") > existing.source.count("::"):
                    better = True
            if better:
                matches[idx] = match
            return
        seen[k] = len(matches)
        matches.append(match)

    # scan nama sumber
    name_only = Path(source_name).name if source_name not in ("<stdin>", "<bytes>") else source_name
    if name_only not in ("<stdin>", "<bytes>"):
        for match in _find_in_text(name_only, patterns, f"{source_name} [filename]", source_name, encoding="plain"):
            _add(match)

    try:
        chunks = list(extract_from_bytes(data, source_name, max_size=len(data) + 1, _depth=0))
    except Exception:
        stats["errors"] += 1
        chunks = []

    for source, text in chunks:
        for match in _find_in_text(text, patterns, source, source_name, encoding="plain"):
            _add(match)
        if not do_decode:
            continue
        if len(text) <= 200000:
            import codecs as _codecs
            rot = _codecs.decode(text, "rot_13")
            if rot != text:
                for match in _find_in_text(rot, rot_patterns, source, source_name, encoding="rot13"):
                    _add(match)

            # Caesar brute force full-text
            if len(text) <= 50000:
                for shift in range(1, 26):
                    if shift == 13:
                        continue
                    out_chars = []
                    for c in text:
                        o = ord(c)
                        if 65 <= o <= 90:
                            out_chars.append(chr(65 + ((o - 65 - shift) % 26)))
                        elif 97 <= o <= 122:
                            out_chars.append(chr(97 + ((o - 97 - shift) % 26)))
                        else:
                            out_chars.append(c)
                    shifted = "".join(out_chars)
                    for match in _find_in_text(shifted, rot_patterns, source, source_name, encoding=f"caesar-{shift}"):
                        _add(match)

            # Atbash full-text
            at_chars = []
            for c in text:
                o = ord(c)
                if 65 <= o <= 90:
                    at_chars.append(chr(65 + (25 - (o - 65))))
                elif 97 <= o <= 122:
                    at_chars.append(chr(97 + (25 - (o - 97))))
                else:
                    at_chars.append(c)
            at = "".join(at_chars)
            if at != text:
                for match in _find_in_text(at, rot_patterns, source, source_name, encoding="atbash"):
                    _add(match)

            # ROT47 full-text (umum di CTF)
            r47_chars = []
            for c in text:
                o = ord(c)
                if 33 <= o <= 126:
                    r47_chars.append(chr(33 + ((o - 33 + 47) % 94)))
                else:
                    r47_chars.append(c)
            r47 = "".join(r47_chars)
            if r47 != text:
                for match in _find_in_text(r47, rot_patterns, source, source_name, encoding="rot47"):
                    _add(match)
            if len(text) <= 50000:
                for shift in range(1, 26):
                    if shift == 13:
                        continue
                    out_chars = []
                    for c in text:
                        o = ord(c)
                        if 65 <= o <= 90:
                            out_chars.append(chr(65 + ((o - 65 - shift) % 26)))
                        elif 97 <= o <= 122:
                            out_chars.append(chr(97 + ((o - 97 - shift) % 26)))
                        else:
                            out_chars.append(c)
                    shifted = "".join(out_chars)
                    for match in _find_in_text(shifted, rot_patterns, source, source_name, encoding=f"caesar-{shift}"):
                        _add(match)
            at_chars = []
            for c in text:
                o = ord(c)
                if 65 <= o <= 90:
                    at_chars.append(chr(65 + (25 - (o - 65))))
                elif 97 <= o <= 122:
                    at_chars.append(chr(97 + (25 - (o - 97))))
                else:
                    at_chars.append(c)
            at = "".join(at_chars)
            if at != text:
                for match in _find_in_text(at, rot_patterns, source, source_name, encoding="atbash"):
                    _add(match)

        token_limit = MAX_DECODE_TOKENS_PER_CHUNK_DEEP if deep else MAX_DECODE_TOKENS_PER_CHUNK
        # Hint-based decode (mis. X-Enc: xor-5a-b64 + token terpisah)
        _hinted_xor_b64(text, patterns, source, source_name, _add)
        _assemble_partial_decodes(text, patterns, source, source_name, _add)

        token_limit = MAX_DECODE_TOKENS_PER_CHUNK_DEEP if deep else MAX_DECODE_TOKENS_PER_CHUNK
        for token in _interesting_tokens(text, max_tokens=token_limit):
            for enc_name, decoded in decode_candidates(token):
                _scan_decoded_text(
                    decoded, enc_name, patterns, source, source_name, _add,
                    token=token, depth=1, max_depth=max(1, decode_depth),
                )

    matches = _suppress_suffix_duplicates(matches)
    stats["matches"] = len(matches)
    stats["files_with_matches"] = len({m.file for m in matches})
    return matches, stats


def matches_to_dicts(matches):
    return [asdict(m) for m in matches]
