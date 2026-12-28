# flagfinder

Tool Python untuk membantu mencari **flag CTF/LKS** di dalam file, folder, arsip, dan file biner.

Dibuat untuk persiapan **LKS Cyber Security** dan juga bisa dipakai untuk **Capture The Flag (CTF)** — fokus ke alur kerja forensik/CTF yang cepat dan rapi.

> Dokumentasi lengkap: lihat [DOKUMENTASI.md](DOKUMENTASI.md).

## Fitur

- Scan **file atau folder** secara rekursif.
- Pola flag default (CTF/LKS umum, termasuk format lomba Indonesia) + pola kustom (`--pattern`) + mode longgar (`--loose`).
- Scan **nama file** juga (kadang flag disimpan di nama file).
- Ekstraksi otomatis:
  - teks biasa (UTF-8/Latin-1),
  - *printable strings* ASCII dari file biner,
  - *strings* UTF-16LE (umum di binary Windows),
  - isi arsip `.zip` / `.jar` / `.apk` / `.tar(.gz/.bz2/.xz)` (sampai kedalaman 2), serta file kompresi tunggal `.gz/.bz2/.xz`,
  - dokumen Office/OpenDocument/ebook berbasis ZIP (`.docx/.xlsx/.pptx/.odt/.ods/.odp/.epub`, dll),
  - database SQLite (`.db/.sqlite/.sqlite3`) — baca tabel & baris,
  - PCAP (`.pcap`) — ekstrak payload/string paket (PCAPNG tetap lewat strings),
  - teks PDF (jika `pypdf` terpasang),
  - metadata/EXIF gambar (jika `Pillow` terpasang).
- Decode otomatis (berlapis, default depth 2): **Base64, Base32, Base58, Base85, Hex, URL encoding, ROT13, ROT47, Caesar (bruteforce), Atbash, XOR single-byte, reverse, binary**.
- Output terminal berwarna + ringkasan.
- Ekspor hasil ke **JSON** (`--json`) untuk dokumentasi/laporan.
- Filter ekstensi, batas ukuran file, opsi skip file tersembunyi.

> Gunakan hanya untuk CTF, lab, atau sistem yang memang kamu miliki / punya izin tertulis untuk diuji.

## Struktur Proyek

```text
flagfinder/
  flagfinder.py          # wrapper (jalankan langsung)
  pyproject.toml         # install sebagai command
  README.md
  DOKUMENTASI.md         # dokumentasi lengkap
  LICENSE
  requirements.txt
  flagfinder/
    __init__.py
    __main__.py          # dukung: python -m flagfinder
    cli.py               # argumen CLI
    scanner.py           # logika scan utama
    extractors.py        # ekstraksi teks/strings/arsip/pdf/exif
    decoders.py          # decode base64/hex/rot13/xor/dsb
    patterns.py          # pola flag default
    reporter.py          # output terminal & JSON
```

## Kebutuhan

- Python 3.10+ (disarankan Python 3.11/3.12)
- Tanpa dependency wajib (stdlib saja sudah bisa jalan)

Dependency opsional (untuk fitur tambahan):

```bash
pip install -r requirements.txt
# atau: pip install -e ".[full]"
```

## Cara Pakai

Dari dalam folder proyek:

```bash
# Scan satu folder challenge
python3 -m flagfinder ./challenge

# Scan satu file
python3 -m flagfinder dump.bin

# Scan beberapa target sekaligus
python3 -m flagfinder file1.txt folder/ dump.pcap

# Baca dari stdin
strings binary.bin | python3 -m flagfinder -

# Tambah pola flag kustom (bisa berulang)
python3 -m flagfinder ./challenge -p 'KKN\{[^}]+\}' -p 'MYFLAG\{[^}]+\}'

# Mode longgar (cocokkan format apa_saja{...})
python3 -m flagfinder ./challenge --loose

# Hanya scan ekstensi tertentu
python3 -m flagfinder ./challenge -e txt -e log -e pcapng

# Simpan hasil ke JSON
python3 -m flagfinder ./challenge --json hasil.json

# Tanpa decode otomatis (lebih cepat)
python3 -m flagfinder ./challenge --no-decode

# Atur kedalaman decode berlapis (default: 2)
python3 -m flagfinder ./challenge --decode-depth 3

# Lihat pola default
python3 -m flagfinder --list-patterns
```

Bisa juga langsung:

```bash
python3 flagfinder.py ./challenge
```

Atau install sebagai command:

```bash
pip install -e .
flagfinder ./challenge
```

## Opsi Penting

| Opsi | Fungsi |
|---|---|
| `target` | File atau folder yang dipindai |
| `-p, --pattern REGEX` | Tambah pola flag kustom (bisa berulang) |
| `--loose` | Cocokkan pola umum `KATA{...}` |
| `-e, --ext EXT` | Filter ekstensi (bisa berulang / koma) |
| `--max-size MB` | Batas ukuran file (default: 20 MB) |
| `--no-decode` | Matikan decode otomatis |
| `--decode-depth N` | Kedalaman decode berlapis 1-4 (default: 2) |
| `--hidden` | Ikut scan file/folder tersembunyi |
| `--json FILE` | Simpan hasil ke JSON |
| `--no-color` | Matikan warna output |
| `-q, --quiet` | Hanya tampilkan temuan (ringkasan ke stderr) |
| `--list-patterns` | Tampilkan pola default |

## Contoh Output

```text
== flagfinder ==
Target : ./challenge
Scan   : 12 file(s)

[FILE] challenge/misc/note.txt
  + LKS{contoh_flag}
    source: challenge/misc/note.txt
    ctx: ...ini adalah LKS{contoh_flag} untuk latihan...

Selesai: 1 temuan dari 1 file (12 file dipindai, 0 error).
```

## Tips Pakai saat LKS / CTF

1. **Mulai cepat:** jalankan `python3 -m flagfinder .` di folder soal.
2. **Kalau format flag aneh:** tambahkan `-p` sesuai format yang diumumkan panitia (contoh: `-p 'LKS\{[^}]+\}'`).
3. **Kalau banyak noise:** jangan pakai `--loose` dulu; pakai pola spesifik.
4. **Kalau flag di-encode berlapis:** naikkan `--decode-depth` (mis. `3`).
5. **File biner/pcap/dump:** tool ini mengekstrak *strings* ASCII/UTF-16LE; untuk analisis lebih dalam lanjutkan dengan `strings`, `binwalk`, `wireshark`, atau `exiftool`.
6. **Simpan bukti:** pakai `--json hasil.json` untuk dokumentasi.

## Batasan (by design)

- Decode bersifat heuristik (bukan brute force semua kombinasi encoding kompleks).
- Arsip dibaca sampai kedalaman 2 level agar aman dan cepat.
- File di atas batas ukuran dilewati (bisa diubah dengan `--max-size`).
- Tool ini pembantu triase, bukan pengganti analisis manual.

## Lisensi

Bebas dipakai untuk belajar/persiapan lomba.
