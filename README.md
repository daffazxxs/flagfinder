# flagfinder

Tool Python untuk membantu mencari **flag CTF/LKS** di dalam file, folder, arsip, file biner, dokumen, database, dan PCAP.

Dibuat untuk persiapan **LKS Cyber Security** dan juga bisa dipakai untuk **Capture The Flag (CTF)** (jeopardy, latihan, kompetisi) — fokus ke alur kerja forensik/CTF yang cepat dan rapi.

> Dokumentasi lengkap: lihat [DOKUMENTASI.md](DOKUMENTASI.md).

## Kenapa pakai flagfinder?

Saat lomba/CTF, flag sering disembunyikan dalam bentuk:
- teks biasa di file/log,
- string di binary/dump,
- encoding (Base64, Hex, URL, ROT13, XOR, dll.),
- arsip/dokumen (ZIP/DOCX/XLSX),
- database SQLite atau capture PCAP.

`flagfinder` membantu triase awal secara otomatis supaya kamu bisa menemukan kandidat flag lebih cepat, lalu lanjut analisis manual bila perlu.

## Fitur

- Scan **satu/lebih file atau folder** secara rekursif.
- Bisa baca input dari **stdin** (`-`).
- Pola flag default (umum CTF/LKS, termasuk format lomba Indonesia) + pola kustom (`--pattern`) + mode longgar (`--loose`).
- Scan **nama file** juga (kadang flag ada di nama file).
- Ekstraksi otomatis:
  - teks biasa (UTF-8/Latin-1),
  - *printable strings* ASCII dari file biner,
  - *strings* UTF-16LE (umum di binary Windows),
  - arsip `.zip` / `.jar` / `.apk` / `.tar(.gz/.bz2/.xz)` (kedalaman 2),
  - file kompresi tunggal `.gz` / `.bz2` / `.xz`,
  - dokumen Office/OpenDocument/ebook berbasis ZIP (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.epub`, dll.),
  - database SQLite (`.db`, `.sqlite`, `.sqlite3`) — schema/tabel/baris,
  - PCAP (`.pcap`) — payload/string paket (PCAPNG tetap lewat strings),
  - teks PDF (opsional, butuh `pypdf`),
  - metadata/EXIF gambar (opsional, butuh `Pillow`).
- Decode otomatis berlapis (default depth 2): **Base64, Base32, Base58, Base85, Hex, URL, ROT13, ROT47, Caesar, Atbash, XOR single-byte, reverse, binary**.
- Output terminal berwarna + konteks temuan.
- Ekspor hasil ke **JSON** (`--json`) untuk dokumentasi/laporan.
- Filter ekstensi, batas ukuran file, scan file tersembunyi, mode quiet.

> Gunakan hanya untuk CTF, lab, latihan, atau sistem yang memang kamu miliki / punya izin tertulis untuk diuji.

## Kebutuhan

- Python **3.10+** (disarankan 3.11/3.12)
- Tanpa dependency wajib (cukup Python stdlib)

Dependency opsional:

```bash
pip install -r requirements.txt
# atau
pip install -e ".[full]"
```

- `pypdf` — ekstrak teks PDF
- `Pillow` — metadata/EXIF gambar

## Instalasi / Menjalankan

### Langsung dari source (tanpa install)

```bash
git clone https://github.com/daffazxxs/flagfinder.git
cd flagfinder
python3 -m flagfinder --help
```

### Jalankan sebagai modul / script

```bash
python3 -m flagfinder <target>
python3 flagfinder.py <target>
```

### Install sebagai command (opsional)

```bash
pip install -e .
flagfinder <target>
```

## Cara Pakai Cepat

```bash
# Scan folder challenge
python3 -m flagfinder ./challenge

# Scan satu file
python3 -m flagfinder dump.bin

# Scan beberapa target sekaligus
python3 -m flagfinder file1.txt folder/ dump.pcap evidence.db

# Baca dari stdin
strings binary.bin | python3 -m flagfinder -

# Pakai pola flag custom (bisa berulang)
python3 -m flagfinder ./challenge -p 'KKN\{[^}]+\}' -p 'MYFLAG\{[^}]+\}'

# Mode longgar untuk format flag tidak dikenal
python3 -m flagfinder ./challenge --loose

# Filter ekstensi
python3 -m flagfinder ./challenge -e txt,log,pcap,db

# Naikkan kedalaman decode berlapis
python3 -m flagfinder ./challenge --decode-depth 3

# Simpan hasil ke JSON
python3 -m flagfinder ./challenge --json hasil.json

# Lihat pola default
python3 -m flagfinder --list-patterns
```

## Opsi CLI

| Opsi | Fungsi |
|---|---|
| `target ...` | Satu/lebih file atau folder yang dipindai (`-` untuk stdin) |
| `-p, --pattern REGEX` | Tambah pola flag kustom (bisa dipakai berulang) |
| `--loose` | Cocokkan pola umum `KATA{...}` |
| `-e, --ext EXT` | Filter ekstensi (bisa berulang / dipisah koma) |
| `--max-size MB` | Batas ukuran file (default: 20 MB) |
| `--no-decode` | Matikan decode otomatis |
| `--decode-depth N` | Kedalaman decode berlapis 1-4 (default: 2) |
| `--hidden` | Ikut scan file/folder tersembunyi |
| `--json FILE` | Simpan hasil ke JSON |
| `--no-color` | Matikan warna output |
| `-q, --quiet` | Hanya tampilkan temuan (ringkasan ke stderr) |
| `--list-patterns` | Tampilkan pola default |
| `--version` | Tampilkan versi |

## Contoh Output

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

## Contoh Output JSON

```json
{
  "tool": "flagfinder",
  "version": "1.1.0",
  "stats": {
    "target": "./challenge",
    "files_scanned": 3,
    "files_with_matches": 1,
    "matches": 1,
    "errors": 0
  },
  "matches": [
    {
      "file": "challenge/access.log",
      "source": "challenge/access.log",
      "flag": "LKS{...}",
      "pattern": "lks\\{[^{}\\n]{1,200}\\}",
      "encoding": "base64",
      "context": "..."
    }
  ]
}
```

## Format yang Didukung

- **Teks/biner**: teks UTF-8/Latin-1, ASCII strings, UTF-16LE strings
- **Arsip/kompresi**: `.zip`, `.jar`, `.apk`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.gz`, `.bz2`, `.xz`
- **Dokumen (ZIP-based)**: `.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.odt`, `.ods`, `.odp`, `.epub`, `.ipa`, `.whl`, `.xpi`
- **Forensik/data**: SQLite (`.db/.sqlite/.sqlite3/.db3`), PCAP (`.pcap`)
- **PDF/Gambar (opsional)**: PDF (`pypdf`), EXIF/metadata gambar (`Pillow`)
- **Nama file**: ikut dipindai

## Decode yang Didukung

Base64, Base32, Base58, Base85, Hex, URL encoding, ROT13, ROT47, Caesar (bruteforce), Atbash, XOR single-byte, reverse, binary.

Decode bisa berlapis (`--decode-depth`, default 2, maks 4), contoh: `base64 -> rot13`.

## Contoh untuk LKS / CTF

```bash
# LKS / artefak log
python3 -m flagfinder ./artefak -p 'LKS\{[^}]+\}'

# CTF format khusus
python3 -m flagfinder . -p 'picoCTF\{[^}]+\}'

# CTF format tidak diketahui
python3 -m flagfinder . --loose

# File forensik
python3 -m flagfinder evidence.db capture.pcap memory.dmp

# Simpan bukti
python3 -m flagfinder . --json hasil.json --no-color > temuan.txt
```

## Tips Pakai saat LKS / CTF

1. **Mulai cepat:** `python3 -m flagfinder .`
2. **Format flag spesifik:** pakai `-p 'FORMAT\{[^}]+\}'` (lebih presisi, minim noise).
3. **Format tidak diketahui:** coba `--loose`.
4. **Flag berlapis encoding:** naikkan `--decode-depth 3`.
5. **File biner/pcap/dump:** tool ini membantu triase; lanjutkan dengan `strings`, `binwalk`, `wireshark`, `exiftool`, `ghidra` bila perlu.
6. **Simpan bukti:** gunakan `--json`.

## Batasan

- Decode bersifat heuristik (bukan brute force semua kombinasi encoding kompleks).
- Arsip dibaca sampai kedalaman 2 level.
- File di atas `--max-size` (default 20 MB) dilewati.
- PCAP diparse sederhana (libpcap). PCAPNG belum diparse struktural (tetap lewat strings).
- SQLite dibaca read-only best-effort.
- Tool ini pembantu triase, bukan pengganti analisis manual.

## Struktur Proyek

```text
flagfinder/
  flagfinder.py          # wrapper: python3 flagfinder.py
  pyproject.toml         # metadata / install command
  README.md
  DOKUMENTASI.md         # dokumentasi lengkap
  LICENSE
  requirements.txt
  samples/               # contoh input
  challenges/            # contoh challenge
  flagfinder/
    __init__.py
    __main__.py          # entry: python -m flagfinder
    cli.py               # argumen CLI
    scanner.py           # scan file/folder/bytes + matching
    extractors.py        # ekstraksi teks/strings/arsip/pdf/exif/sqlite/pcap
    decoders.py          # decode base64/hex/rot13/xor/dsb
    patterns.py          # pola flag default
    reporter.py          # output terminal & JSON
```

## Kontribusi

Ide kontribusi yang berguna:
- tambah pola flag CTF/LKS yang umum,
- tambah decoder/format forensik baru,
- tambah test case untuk artefak CTF.

Silakan buka issue/PR di GitHub.

## Lisensi

MIT License. Lihat file [LICENSE](LICENSE).
