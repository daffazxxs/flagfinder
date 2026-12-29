# flagfinder

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Version](https://img.shields.io/badge/Version-2.2.0-orange)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)

> 🇮🇩 [Bahasa Indonesia](#bahasa-indonesia) | 🇬🇧 [English](#english)

Tool Python untuk mencari flag CTF/LKS dari file, folder, arsip, biner, dokumen, database, dan PCAP.  
A Python tool to find CTF/LKS flags in files, folders, archives, binaries, documents, databases, and PCAPs.

---

## Bahasa Indonesia

### Tentang

**flagfinder** membantu triase cepat saat **LKS Cyber Security** maupun **Capture The Flag (CTF)**. Tool ini memindai artefak, mengekstrak teks/string, mencoba decode otomatis, lalu mencocokkan pola flag.

> Gunakan hanya untuk CTF, lab, latihan, atau sistem yang kamu miliki / punya izin tertulis.

Dokumentasi lengkap: [DOKUMENTASI.md](DOKUMENTASI.md)

### Fitur

- Scan satu/lebih file atau folder (rekursif), termasuk input dari **stdin** (`-`).
- Pola flag default (CTF/LKS/format lomba Indonesia) + pola kustom (`--pattern`) + mode longgar (`--loose`).
- Scan nama file (flag di filename juga terdeteksi).
- Ekstraksi: teks UTF-8/Latin-1, ASCII strings, UTF-16LE strings.
- Format: arsip (`.zip/.jar/.apk/.tar/.tar.gz/.tgz/.tar.bz2/.tar.xz`), kompresi tunggal (`.gz/.bz2/.xz`), dokumen ZIP-based (`.docx/.xlsx/.pptx/.odt/.ods/.odp/.epub/.ipa/.whl/.xpi`), SQLite (`.db/.sqlite/.sqlite3/.db3`), PCAP (`.pcap`), PDF (termasuk decode stream ASCII85/Flate), metadata/EXIF gambar (opsional).
- Carving arsip tertanam/polyglot (mis. ZIP yang di-append ke PNG/JPG/binari).
- Decode otomatis berlapis (default depth 3, mode `--deep` lebih agresif): Base64, Base32, Base58, Base85, Hex, Hex-escape, Unicode-escape, Octal, URL, ROT13, ROT47, Caesar, Atbash, XOR single-byte, reverse, binary, Morse.
- Deteksi flag terpecah/ter-encode dari hint (mis. `xor-5a-b64` + token `seq 1/3..3/3`) lalu merakit otomatis.
- Output terminal berwarna + konteks, ekspor JSON (`--json`).

### Kebutuhan

- Python 3.10+ (disarankan 3.11/3.12)
- Tanpa dependency wajib (stdlib)

Opsional:
```bash
pip install -r requirements.txt
# atau
pip install -e ".[full]"
```

### Instalasi / Menjalankan

```bash
git clone https://github.com/daffazxxs/flagfinder.git
cd flagfinder
python3 -m flagfinder --help
```

Tanpa install:
```bash
python3 -m flagfinder <target>
python3 flagfinder.py <target>
```

Install sebagai command (opsional):
```bash
pip install -e .
flagfinder <target>
```

### Contoh Pakai

```bash
# Scan folder challenge
python3 -m flagfinder ./challenge

# Scan file
python3 -m flagfinder dump.bin

# Multi target
python3 -m flagfinder file1.txt folder/ dump.pcap evidence.db

# Dari stdin
strings binary.bin | python3 -m flagfinder -

# Pola custom
python3 -m flagfinder ./challenge -p 'KKN\{[^}]+\}' -p 'MYFLAG\{[^}]+\}'

# Mode longgar
python3 -m flagfinder ./challenge --loose

# Filter ekstensi
python3 -m flagfinder ./challenge -e txt,log,pcap,db

# Decode berlapis lebih dalam
python3 -m flagfinder ./challenge --decode-depth 3

# Simpan JSON
python3 -m flagfinder ./challenge --json hasil.json

# Lihat pola default
python3 -m flagfinder --list-patterns
```

### Opsi CLI

| Opsi | Fungsi |
|---|---|
| `target ...` | File/folder yang dipindai (`-` untuk stdin) |
| `-p, --pattern REGEX` | Tambah pola flag kustom (bisa berulang) |
| `--loose` | Cocokkan pola umum `KATA{...}` |
| `-e, --ext EXT` | Filter ekstensi (bisa berulang / koma) |
| `--max-size MB` | Batas ukuran file (default: 20 MB) |
| `--no-decode` | Matikan decode otomatis |
| `--decode-depth N` | Kedalaman decode berlapis 1-5 (default: 3) |
| `--deep` | Mode scan lebih dalam (lebih banyak kandidat decode, depth minimal 4) |
| `--hidden` | Ikut scan file/folder tersembunyi |
| `--json FILE` | Simpan hasil ke JSON |
| `--no-color` | Matikan warna output |
| `-q, --quiet` | Hanya tampilkan temuan |
| `--list-patterns` | Tampilkan pola default |
| `--version` | Tampilkan versi |

### Contoh Output

```text
== flagfinder ==
Target : ./challenge
Scan   : 3 file(s)

[FILE] challenge/access.log
  + LKS{b4s3_64_d1_l0g_1tu_p3nt1ng} (base64)
    source: challenge/access.log
    ctx: LKS{b4s3_64_d1_l0g_1tu_p3nt1ng} (decoded from base64)

Selesai: 1 temuan dari 1 file (3 file dipindai, 0 error).
```

### Tips LKS / CTF

1. Mulai cepat: `python3 -m flagfinder .`
2. Format flag spesifik: pakai `-p 'LKS\{[^}]+\}'`.
3. Format tidak diketahui: pakai `--loose`.
4. Encoding berlapis: naikkan `--decode-depth 3`.
5. Simpan bukti: `--json hasil.json`.

### Batasan

- Decode bersifat heuristik (bukan brute force semua kombinasi).
- Arsip dibaca sampai kedalaman 3 level.
- File > `--max-size` dilewati (default 20 MB).
- PCAP diparse sederhana; PCAPNG tetap lewat strings.
- Tool ini pembantu triase, bukan pengganti analisis manual.

---

## English

### About

**flagfinder** helps with quick triage during **LKS Cyber Security** competitions and **Capture The Flag (CTF)** events. It scans artifacts, extracts text/strings, tries automatic decoding, and matches flag patterns.

> Use only for CTFs, labs, practice, or systems you own / have explicit permission to test.

Full documentation (Indonesian): [DOKUMENTASI.md](DOKUMENTASI.md)

### Features

- Scan one or more files/folders recursively, including **stdin** input (`-`).
- Default flag patterns (common CTF/LKS/Indonesian competition formats) + custom patterns (`--pattern`) + loose mode (`--loose`).
- Scans filenames too (flags in filenames are detected).
- Extraction: UTF-8/Latin-1 text, ASCII strings, UTF-16LE strings.
- Formats: archives (`.zip/.jar/.apk/.tar/.tar.gz/.tgz/.tar.bz2/.tar.xz`), single compressed files (`.gz/.bz2/.xz`), ZIP-based documents (`.docx/.xlsx/.pptx/.odt/.ods/.odp/.epub/.ipa/.whl/.xpi`), SQLite (`.db/.sqlite/.sqlite3/.db3`), PCAP (`.pcap`), PDF (including ASCII85/Flate stream decode), image EXIF/metadata (optional).
- Carves embedded/polyglot archives (e.g. ZIP appended to PNG/JPG/binary).
- Automatic layered decoding (default depth 3, `--deep` for more aggressive scanning): Base64, Base32, Base58, Base85, Hex, Hex-escape, Unicode-escape, Octal, URL, ROT13, ROT47, Caesar, Atbash, single-byte XOR, reverse, binary, Morse.
- Detects fragmented/encoded flags from hints (e.g. `xor-5a-b64` + `seq 1/3..3/3` tokens) and reassembles them.
- Colored terminal output with context, JSON export (`--json`).

### Requirements

- Python 3.10+ (3.11/3.12 recommended)
- No required dependencies (stdlib only)

Optional:
```bash
pip install -r requirements.txt
# or
pip install -e ".[full]"
```

### Install / Run

```bash
git clone https://github.com/daffazxxs/flagfinder.git
cd flagfinder
python3 -m flagfinder --help
```

Run without installing:
```bash
python3 -m flagfinder <target>
python3 flagfinder.py <target>
```

Install as a command (optional):
```bash
pip install -e .
flagfinder <target>
```

### Usage Examples

```bash
# Scan a challenge folder
python3 -m flagfinder ./challenge

# Scan a single file
python3 -m flagfinder dump.bin

# Multiple targets
python3 -m flagfinder file1.txt folder/ dump.pcap evidence.db

# Read from stdin
strings binary.bin | python3 -m flagfinder -

# Custom flag pattern
python3 -m flagfinder ./challenge -p 'KKN\{[^}]+\}' -p 'MYFLAG\{[^}]+\}'

# Loose mode
python3 -m flagfinder ./challenge --loose

# Filter extensions
python3 -m flagfinder ./challenge -e txt,log,pcap,db

# Deeper layered decoding
python3 -m flagfinder ./challenge --decode-depth 3

# Save JSON report
python3 -m flagfinder ./challenge --json result.json

# List default patterns
python3 -m flagfinder --list-patterns
```

### CLI Options

| Option | Description |
|---|---|
| `target ...` | One or more files/folders to scan (`-` for stdin) |
| `-p, --pattern REGEX` | Add custom flag regex (repeatable) |
| `--loose` | Match generic `WORD{...}` pattern |
| `-e, --ext EXT` | Filter extensions (repeatable / comma-separated) |
| `--max-size MB` | Max file size (default: 20 MB) |
| `--no-decode` | Disable automatic decoding |
| `--decode-depth N` | Layered decode depth 1-5 (default: 3) |
| `--deep` | Deeper scan mode (more decode candidates, min depth 4) |
| `--hidden` | Include hidden files/folders |
| `--json FILE` | Save results to JSON |
| `--no-color` | Disable colored output |
| `-q, --quiet` | Show findings only |
| `--list-patterns` | Show default patterns |
| `--version` | Show version |

### Example Output

```text
== flagfinder ==
Target : ./challenge
Scan   : 3 file(s)

[FILE] challenge/access.log
  + LKS{b4s3_64_d1_l0g_1tu_p3nt1ng} (base64)
    source: challenge/access.log
    ctx: LKS{b4s3_64_d1_l0g_1tu_p3nt1ng} (decoded from base64)

Selesai: 1 temuan dari 1 file (3 file dipindai, 0 error).
```

### LKS / CTF Tips

1. Start fast: `python3 -m flagfinder .`
2. Known flag format: use `-p 'LKS\{[^}]+\}'` for precision.
3. Unknown format: try `--loose`.
4. Layered encoding: increase `--decode-depth 3`.
5. Save evidence: `--json result.json`.

### Limitations

- Decoding is heuristic (not a full brute force of every possible encoding chain).
- Archives are scanned up to depth 3.
- Files larger than `--max-size` are skipped (default 20 MB).
- PCAP parsing is basic (libpcap). PCAPNG is handled via strings extraction.
- This is a triage helper, not a replacement for manual analysis.

---

## Project Structure

```text
flagfinder/
  flagfinder.py          # wrapper script
  pyproject.toml         # package metadata / command install
  README.md
  DOKUMENTASI.md         # full docs (Indonesian)
  LICENSE
  requirements.txt
  samples/               # sample inputs
  challenges/            # sample challenge
  flagfinder/
    __init__.py
    __main__.py          # python -m flagfinder
    cli.py               # CLI arguments
    scanner.py           # scanning/matching logic
    extractors.py        # text/strings/archive/pdf/exif/sqlite/pcap extraction
    decoders.py          # decoders (base64/hex/rot13/xor/etc.)
    patterns.py          # default flag patterns
    reporter.py          # terminal/JSON output
```

## Lisensi / License

**MIT License**

Copyright (c) 2026 flagfinder contributors

Proyek ini dilisensikan di bawah MIT License. Lihat file [LICENSE](LICENSE) untuk teks lengkap.  
This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
