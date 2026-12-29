import binascii
import bz2
import gzip
import io
import lzma
import re
import sqlite3
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

TEXT_EXTENSIONS = {
    ".txt", ".md", ".py", ".js", ".ts", ".html", ".htm", ".css", ".json", ".xml",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".log", ".csv",
    ".sh", ".bat", ".ps1", ".c", ".cpp", ".h", ".java", ".go", ".rs", ".php",
    ".sql", ".rb", ".lua",
}

# Ekstensi yang biasanya biner tapi tetap berguna untuk "strings".
BINARY_EXTENSIONS = {
    ".exe", ".dll", ".so", ".elf", ".bin", ".dat", ".out", ".class", ".jar",
    ".pcap", ".pcapng", ".mem", ".raw", ".img", ".iso",
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".jar", ".apk", ".tar", ".gz", ".tgz", ".bz2", ".xz",
    # Format berbasis ZIP (Office/OpenDocument/ebook/dsb.)
    ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".whl", ".xpi",
}

MAX_ARCHIVE_MEMBERS = 200
MAX_ARCHIVE_MEMBER_SIZE = 5 * 1024 * 1024  # 5 MB per member
MAX_ARCHIVE_DEPTH = 3


def _read_bytes(path: Path, max_size: int) -> bytes | None:
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size > max_size:
        return None
    try:
        return path.read_bytes()
    except OSError:
        return None


def extract_strings(data: bytes, min_len: int = 4):
    """Yield printable ASCII strings from binary data."""
    pattern = rb"[\x20-\x7e\t]{%d,}" % min_len
    for m in re.finditer(pattern, data):
        chunk = m.group()
        try:
            yield chunk.decode("latin-1", errors="ignore")
        except Exception:
            continue


def extract_wide_strings(data: bytes, min_len: int = 4):
    """Yield UTF-16LE ASCII-range strings (umum di binary Windows)."""
    # Pola: (char printable + null) berulang
    pattern = rb"(?:[\x20-\x7e]\x00){%d,}" % min_len
    for m in re.finditer(pattern, data):
        chunk = m.group()
        try:
            text = chunk.decode("utf-16-le", errors="ignore")
            if text.strip():
                yield text
        except Exception:
            continue


def _decode_text(data: bytes) -> str:
    for enc in ("utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", errors="ignore")


def _pdf_decode_stream(raw: bytes, filters):
    data = raw
    for f in filters:
        name = f.strip().lstrip('/')
        if name == 'FlateDecode':
            try:
                data = zlib.decompress(data)
            except Exception:
                try:
                    data = zlib.decompress(data, -15)
                except Exception:
                    return None
        elif name in ('ASCII85Decode', 'A85'):
            s = data.strip()
            if s.startswith(b'<~'):
                s = s[2:]
            if s.endswith(b'~>'):
                s = s[:-2]
            try:
                import base64 as _b64
                data = _b64.a85decode(s, adobe=False)
            except Exception:
                return None
        elif name in ('ASCIIHexDecode', 'AHx'):
            s = re.sub(rb'\s+', b'', data)
            if s.endswith(b'>'):
                s = s[:-1]
            try:
                if len(s) % 2 == 1:
                    s = s + b'0'
                data = binascii.unhexlify(s)
            except Exception:
                return None
        else:
            break
    return data


def extract_from_pdf_streams(data: bytes):
    """Decode PDF content streams (ASCII85/Flate/ASCIIHex) untuk scan lebih dalam."""
    try:
        for i, m in enumerate(re.finditer(rb'<<([^>]{0,500})>>\s*stream\r?\n', data, re.DOTALL)):
            if i >= 80:
                break
            header = m.group(1)
            start = m.end()
            end = data.find(b'endstream', start)
            if end == -1:
                continue
            raw = data[start:end].rstrip(b'\r\n')
            filters = []
            fm = re.search(rb'/Filter\s*(\[.*?\]|/\S+)', header, re.DOTALL)
            if fm:
                val = fm.group(1)
                if val.startswith(b'['):
                    filters = [x.decode('latin-1', errors='ignore') for x in re.findall(rb'/([A-Za-z0-9]+)', val)]
                else:
                    filters = [val.lstrip(b'/').decode('latin-1', errors='ignore')]
            decoded = _pdf_decode_stream(raw, filters)
            if decoded is None:
                continue
            if not decoded:
                continue
            # coba sebagai teks/pdf command stream
            text = decoded.decode('latin-1', errors='ignore')
            if text.strip():
                yield f'pdf:stream:{i+1}', text
    except Exception:
        return


def extract_from_pdf(data: bytes):
    """Extract text from PDF if pypdf/PyPDF2 is available."""
    reader_cls = None
    try:
        from pypdf import PdfReader  # type: ignore
        reader_cls = PdfReader
    except Exception:
        try:
            from PyPDF2 import PdfReader  # type: ignore
            reader_cls = PdfReader
        except Exception:
            reader_cls = None
    if reader_cls is not None:
        try:
            reader = reader_cls(io.BytesIO(data))
            for i, page in enumerate(reader.pages[:50]):
                text = page.extract_text() or ""
                if text.strip():
                    yield f"pdf:page:{i + 1}", text
        except Exception:
            pass
    # Selalu coba decode stream mentah juga (menangkap teks tersembunyi/objek lain)
    for item in extract_from_pdf_streams(data) or []:
        yield item


def extract_from_image_metadata(path: Path):
    """Extract EXIF/metadata text from image if Pillow is available."""
    try:
        from PIL import Image, ExifTags  # type: ignore
    except Exception:
        return
    try:
        with Image.open(path) as img:
            info = getattr(img, "info", {}) or {}
            for k, v in info.items():
                if isinstance(v, (str, bytes)):
                    text = v.decode("latin-1", errors="ignore") if isinstance(v, bytes) else v
                    if text.strip():
                        yield f"image-meta:{k}", text
            exif = img.getexif()
            if exif:
                for tag_id, value in exif.items():
                    tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if isinstance(value, (str, bytes, int, float)):
                        text = value.decode("latin-1", errors="ignore") if isinstance(value, bytes) else str(value)
                        if text.strip():
                            yield f"exif:{tag}", text
    except Exception:
        return


def _iter_zip(data: bytes, source_name: str, max_size: int, _depth: int):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for i, info in enumerate(zf.infolist()):
                if i >= MAX_ARCHIVE_MEMBERS:
                    break
                if info.is_dir() or info.file_size > MAX_ARCHIVE_MEMBER_SIZE:
                    continue
                try:
                    member = zf.read(info.filename)
                except Exception:
                    continue
                label = f"{source_name}::{info.filename}"
                yield from extract_from_bytes(member, label, max_size=max_size, _depth=_depth + 1)
    except Exception:
        return


def _iter_tar(data: bytes, source_name: str, max_size: int, _depth: int):
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for i, member in enumerate(tf.getmembers()):
                if i >= MAX_ARCHIVE_MEMBERS:
                    break
                if not member.isfile() or member.size > MAX_ARCHIVE_MEMBER_SIZE:
                    continue
                try:
                    f = tf.extractfile(member)
                    if not f:
                        continue
                    blob = f.read()
                except Exception:
                    continue
                label = f"{source_name}::{member.name}"
                yield from extract_from_bytes(blob, label, max_size=max_size, _depth=_depth + 1)
    except Exception:
        return


def extract_from_sqlite(path: Path, max_rows: int = 2000):
    """Extract table/row text from SQLite database."""
    con = None
    try:
        # buka read-only jika memungkinkan
        uri = f"file:{path.as_posix()}?mode=ro"
        try:
            con = sqlite3.connect(uri, uri=True)
        except Exception:
            con = sqlite3.connect(str(path))
        con.row_factory = sqlite3.Row
        cur = con.cursor()
        cur.execute("SELECT name, type, sql FROM sqlite_master WHERE type IN ('table','view') ORDER BY name")
        objects = cur.fetchall()
        for obj in objects:
            name = obj["name"]
            if not name or name.startswith("sqlite_"):
                continue
            # schema
            schema = obj["sql"] or ""
            if schema.strip():
                yield f"sqlite:schema:{name}", schema
            # rows
            try:
                cur2 = con.cursor()
                cur2.execute(f'SELECT * FROM "{name}" LIMIT {int(max_rows)}')
                cols = [d[0] for d in (cur2.description or [])]
                if cols:
                    yield f"sqlite:table:{name}:columns", ",".join(cols)
                count = 0
                for row in cur2:
                    parts = []
                    for col in cols:
                        val = row[col]
                        if val is None:
                            continue
                        if isinstance(val, bytes):
                            # coba decode; kalau biner, hex ringkas
                            try:
                                t = val.decode("utf-8")
                            except Exception:
                                t = val.decode("latin-1", errors="ignore")
                            # kalau banyak non-printable, tampilkan hex pendek
                            nonp = sum(1 for b in val[:200] if b < 9 or (13 < b < 32) or b > 126)
                            if nonp > 8:
                                t = val[:256].hex()
                        else:
                            t = str(val)
                        if t:
                            parts.append(f"{col}={t}")
                    if parts:
                        yield f"sqlite:table:{name}:row:{count+1}", " | ".join(parts)
                    count += 1
                    if count >= max_rows:
                        break
            except Exception:
                continue
    except Exception:
        return
    finally:
        try:
            if con:
                con.close()
        except Exception:
            pass


def extract_from_pcap(data: bytes):
    """Basic PCAP (libpcap) payload extractor. Returns (label, text) pairs."""
    if len(data) < 24:
        return
    magic = data[:4]
    endian = None
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"  # little-endian
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"  # big-endian
    elif magic in (b"\x0a\x0d\x0d\x0a",):
        # PCAPNG - terlalu kompleks untuk parser sederhana; andalkan strings.
        return
    else:
        return
    try:
        hdr = struct.unpack(endian + "IHHIIII", data[:24])
        linktype = hdr[6]
        offset = 24
        max_packets = 5000
        count = 0
        out_parts = []
        while offset + 16 <= len(data) and count < max_packets:
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset:offset+16])
            offset += 16
            if incl_len <= 0 or incl_len > len(data) - offset:
                break
            pkt = data[offset:offset+incl_len]
            offset += incl_len
            count += 1
            payload = pkt
            # Ethernet
            if linktype == 1 and len(pkt) >= 14:
                payload = pkt[14:]
                # strip simple IPv4/TCP/UDP header heuristically
                if len(payload) >= 20 and (payload[0] >> 4) == 4:
                    ihl = (payload[0] & 0x0F) * 4
                    if 20 <= ihl <= len(payload):
                        proto = payload[9]
                        ip_payload = payload[ihl:]
                        if proto == 6 and len(ip_payload) >= 20:  # TCP
                            data_off = ((ip_payload[12] >> 4) & 0x0F) * 4
                            if 20 <= data_off <= len(ip_payload):
                                payload = ip_payload[data_off:]
                        elif proto == 17 and len(ip_payload) >= 8:  # UDP
                            payload = ip_payload[8:]
                        else:
                            payload = ip_payload
            # Ambil printable strings dari payload paket
            for s in extract_strings(payload, min_len=6):
                out_parts.append(s)
            # Batas total agar tidak meledak
            if sum(len(s) for s in out_parts) > 500000:
                break
        if out_parts:
            # dedupe berurutan ringan
            seen = set()
            uniq = []
            for s in out_parts:
                if s not in seen:
                    seen.add(s)
                    uniq.append(s)
            yield "pcap:payload-strings", "\n".join(uniq[:5000])
    except Exception:
        return


def _carve_embedded_archives(data: bytes, source: str, max_size: int, _depth: int):
    """Carve arsip yang tertanam/appended di dalam file biner (polyglot)."""
    # ZIP embedded
    seen = set()
    start = 0
    while True:
        idx = data.find(b'PK\x03\x04', start)
        if idx == -1 or idx in seen:
            break
        seen.add(idx)
        if len(seen) > 5:
            break
        try:
            with zipfile.ZipFile(io.BytesIO(data[idx:])) as zf:
                names = zf.namelist()
                if names:
                    for i, info in enumerate(zf.infolist()):
                        if i >= MAX_ARCHIVE_MEMBERS:
                            break
                        if info.is_dir() or info.file_size > MAX_ARCHIVE_MEMBER_SIZE:
                            continue
                        try:
                            member = zf.read(info.filename)
                        except Exception:
                            continue
                        label = f"{source}::embedded(zip@{idx})::{info.filename}"
                        yield from extract_from_bytes(member, label, max_size=max_size, _depth=_depth + 1)
        except Exception:
            pass
        start = idx + 1


def extract_from_bytes(data: bytes, source: str, max_size: int, _depth: int = 0):
    """Yield (source, text) pairs from raw bytes."""
    if not data:
        return

    # Coba sebagai teks penuh.
    text = _decode_text(data)
    if text.strip():
        yield source, text

    # Untuk data biner/non-utf8, strings sering lebih berguna.
    # Hindari duplikasi besar: hanya emit strings jika ada byte non-printable signifikan.
    sample = data[:4096]
    non_printable = sum(1 for b in sample if b < 9 or (13 < b < 32) or b > 126)
    if non_printable > 16:
        strings_blob = "\n".join(extract_strings(data, min_len=4))
        if strings_blob.strip():
            yield f"{source} [strings]", strings_blob
        wide = "\n".join(extract_wide_strings(data, min_len=4))
        if wide.strip() and wide != strings_blob:
            yield f"{source} [strings-utf16le]", wide

    if _depth >= MAX_ARCHIVE_DEPTH:
        return

    # Arsip (dibatasi kedalaman agar aman).
    lower = source.lower()
    zip_like = (".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".epub", ".whl", ".xpi", ".ipa")
    if lower.endswith(zip_like):
        yield from _iter_zip(data, source, max_size=max_size, _depth=_depth)
    elif lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
        yield from _iter_tar(data, source, max_size=max_size, _depth=_depth)
    elif lower.endswith((".gz", ".bz2", ".xz")):
        # Bisa jadi tar terkompresi atau file tunggal terkompresi.
        # Coba sebagai tar dulu.
        tar_any = False
        for item in _iter_tar(data, source, max_size=max_size, _depth=_depth):
            tar_any = True
            yield item
        if not tar_any:
            # Coba dekompresi file tunggal.
            try:
                if lower.endswith(".gz"):
                    raw = gzip.decompress(data)
                elif lower.endswith(".bz2"):
                    raw = bz2.decompress(data)
                else:
                    raw = lzma.decompress(data)
                if raw and len(raw) <= max_size:
                    inner_name = source.rsplit(".", 1)[0]
                    yield from extract_from_bytes(raw, inner_name, max_size=max_size, _depth=_depth + 1)
            except Exception:
                pass

    # PDF
    if lower.endswith(".pdf"):
        for label, pdf_text in extract_from_pdf(data) or []:
            yield f"{source} [{label}]", pdf_text

    # Carve embedded archives (polyglot seperti PNG+ZIP)
    if _depth < MAX_ARCHIVE_DEPTH and b'PK\x03\x04' in data:
        is_zip_like = lower.endswith((".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".epub", ".whl", ".xpi", ".ipa"))
        # kalau zip normal, tetap carve hanya jika ada signature tambahan di offset > 0
        if not is_zip_like or data.find(b'PK\x03\x04', 1) != -1:
            for item in _carve_embedded_archives(data, source, max_size=max_size, _depth=_depth):
                yield item

    # PCAP (libpcap)
    if lower.endswith(".pcap"):
        for label, pcap_text in extract_from_pcap(data) or []:
            yield f"{source} [{label}]", pcap_text


def _looks_like_sqlite(data: bytes) -> bool:
    return data.startswith(b"SQLite format 3\x00")


def extract_from_path(path: Path, max_size: int):
    """Yield (source, text) pairs from a file path."""
    data = _read_bytes(path, max_size=max_size)
    if data is None:
        return

    yield from extract_from_bytes(data, str(path), max_size=max_size, _depth=0)

    # SQLite database (perlu path)
    lower = path.suffix.lower()
    if lower in {".db", ".sqlite", ".sqlite3", ".db3"} or _looks_like_sqlite(data):
        for label, text in extract_from_sqlite(path) or []:
            yield f"{path} [{label}]", text

    # Metadata gambar (perlu path, bukan bytes)
    if lower in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp"}:
        for label, text in extract_from_image_metadata(path) or []:
            yield f"{path} [{label}]", text
